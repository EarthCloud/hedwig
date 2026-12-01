/* interpose.c - LD_PRELOAD 拦截器 (hedwig 运行时)
 *
 * 职责:
 *   1. connect/bind 白名单强制: 目标不在规则允许列表 -> EPERM + 审计日志
 *      (内核 Landlock 网络能力 6.7+ 才完整; 6.6 上用用户态拦截兜底,
 *       与 sydbox 等沙箱的用户态网络代理思路一致)
 *   2. execve 审计与策略复核: 记录每次执行, 未列入执行白名单 -> EACCES
 *      (权威执行拦截仍是内核 Landlock EXECUTE; 此处提供审计日志与纵深防御)
 *
 * 由 sbx 设置 HEDWIG_RULE / HEDWIG_LOG 环境变量后注入目标进程(子进程继承).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "rule_json.h"

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*bind_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*execve_fn)(const char *, char *const[], char *const[]);

static connect_fn real_connect = NULL;
static bind_fn real_bind = NULL;
static execve_fn real_execve = NULL;

/* 策略(从规则 JSON 装载) */
typedef struct {
    char host[256];
    int port;        /* 0 = 任意端口 */
    int has_port;
} NetEntry;

static NetEntry *conn_allow = NULL;
static int conn_allow_n = 0;
static NetEntry *bind_allow = NULL;
static int bind_allow_n = 0;
static char **unix_allow = NULL;
static int unix_allow_n = 0;
static char **exec_allow = NULL;
static int exec_allow_n = 0;
static char **exec_deny = NULL;
static int exec_deny_n = 0;

static FILE *logf = NULL;
static int log_to_stderr = 0;

static void now_str(char *buf, size_t n) {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tmv);
}

static void audit(const char *tag, const char *fmt, ...) {
    char ts[32];
    now_str(ts, sizeof(ts));
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (logf) {
        fprintf(logf, "[%s][SBX-NET] %s %s\n", ts, tag, line);
        fflush(logf);
    }
    if (log_to_stderr) fprintf(stderr, "[%s][SBX-NET] %s %s\n", ts, tag, line);
}

/* ---------------- 规则装载 ---------------- */
static int load_net_list(const struct json_object *arr, NetEntry **out) {
    if (!json_object_is_type(arr, json_type_array)) return 0;
    size_t n = rule_array_len(arr);
    *out = (NetEntry *)calloc((size_t)(n ? n : 1), sizeof(NetEntry));
    if (!*out) return 0;
    int w = 0;
    for (size_t i = 0; i < n; i++) {
        const struct json_object *e = json_object_array_get_idx(arr, i);
        const char *host = rule_string(rule_field(e, "host"));
        if (!host) host = rule_string(rule_field(e, "addr"));
        struct json_object *portv = rule_field(e, "port");
        if (!host) continue;
        snprintf((*out)[w].host, sizeof((*out)[w].host), "%s", host);
        if (json_object_is_type(portv, json_type_int) || json_object_is_type(portv, json_type_double)) {
            (*out)[w].port = json_object_get_int(portv);
            (*out)[w].has_port = 1;
        }
        w++;
    }
    return w;
}

static void load_str_list(const struct json_object *arr, char ***out, int *out_n) {
    if (!json_object_is_type(arr, json_type_array)) return;
    *out = calloc(rule_array_len(arr), sizeof(char *));
    if (!*out) return;
    for (size_t i = 0; i < rule_array_len(arr); i++) {
        const char *s = rule_string(json_object_array_get_idx(arr, i));
        char *copy = s && *s ? strdup(s) : NULL;
        if (copy) (*out)[(*out_n)++] = copy;
    }
}

static void load_policy(void) {
    const char *rule_path = getenv("HEDWIG_RULE");
    if (!rule_path) { audit("!", "未设置 HEDWIG_RULE, 拦截器按全拒绝运行"); return; }
    struct json_object *root = rule_read(rule_path);
    if (!root) { audit("!", "规则 JSON 解析失败"); return; }
    const struct json_object *net = rule_field(root, "network");
    if (net) {
        conn_allow_n = load_net_list(rule_field(net, "connect"), &conn_allow);
        bind_allow_n = load_net_list(rule_field(net, "bind"), &bind_allow);
        load_str_list(rule_field(net, "unix_connect"), &unix_allow, &unix_allow_n);
    }
    const struct json_object *ex = rule_field(root, "exec");
    if (ex) {
        load_str_list(rule_field(ex, "allow"), &exec_allow, &exec_allow_n);
        load_str_list(rule_field(ex, "deny"), &exec_deny, &exec_deny_n);
    }
    json_object_put(root);
    audit("POLICY", "网络 connect 白名单 %d 条, bind 白名单 %d 条, "
                    "执行白名单 %d 条 / 黑名单 %d 条",
          conn_allow_n, bind_allow_n, exec_allow_n, exec_deny_n);
}

/* ---------------- 网络判定 ---------------- */
static int ipv4_in_list(const struct sockaddr_in *sa, const NetEntry *list, int n) {
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
    int port = ntohs(sa->sin_port);
    for (int i = 0; i < n; i++) {
        int host_ok = (!strcmp(list[i].host, ip) ||
                       !strcmp(list[i].host, "0.0.0.0") ||
                       !strcmp(list[i].host, "*"));
        if (!host_ok) continue;
        if (list[i].has_port && list[i].port != port && list[i].port != 0) continue;
        if (list[i].port == 0 && !list[i].has_port) continue;
        return 1;
    }
    return 0;
}

static int ipv6_in_list(const struct sockaddr_in6 *sa, const NetEntry *list, int n) {
    char ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &sa->sin6_addr, ip, sizeof(ip));
    int port = ntohs(sa->sin6_port);
    for (int i = 0; i < n; i++) {
        int host_ok = (!strcmp(list[i].host, ip) ||
                       !strcmp(list[i].host, "::") ||
                       !strcmp(list[i].host, "*"));
        if (!host_ok) continue;
        if (list[i].has_port && list[i].port != port && list[i].port != 0) continue;
        if (list[i].port == 0 && !list[i].has_port) continue;
        return 1;
    }
    return 0;
}

static int net_denied(const struct sockaddr *addr, socklen_t addrlen,
                      const NetEntry *list, int n, char *desc, size_t dlen) {
    if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)addr;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
        snprintf(desc, dlen, "%s:%d", ip, ntohs(sa->sin_port));
        return !ipv4_in_list(sa, list, n);
    }
    if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)addr;
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &sa6->sin6_addr, ip, sizeof(ip));
        snprintf(desc, dlen, "[%s]:%d", ip, ntohs(sa6->sin6_port));
        return !ipv6_in_list(sa6, list, n);
    }
    if (addr->sa_family == AF_UNIX) {
        const char *p = ((const struct sockaddr_un *)addr)->sun_path;
        for (int i = 0; i < unix_allow_n; i++)
            if (!strcmp(p, unix_allow[i])) return 0;
        snprintf(desc, dlen, "unix:%s", p);
        return 1;
    }
    snprintf(desc, dlen, "family=%d", addr->sa_family);
    return 1; /* 未知地址族: 默认拒绝 */
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!real_connect) real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    char desc[128] = "";
    if (net_denied(addr, addrlen, conn_allow, conn_allow_n, desc, sizeof(desc))) {
        audit("DENY connect", "%s (不在网络白名单)", desc);
        errno = EPERM;
        return -1;
    }
    audit("ALLOW connect", "%s", desc);
    return real_connect(sockfd, addr, addrlen);
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!real_bind) real_bind = (bind_fn)dlsym(RTLD_NEXT, "bind");
    char desc[128] = "";
    if (net_denied(addr, addrlen, bind_allow, bind_allow_n, desc, sizeof(desc))) {
        audit("DENY bind", "%s (不在监听白名单)", desc);
        errno = EPERM;
        return -1;
    }
    audit("ALLOW bind", "%s", desc);
    return real_bind(sockfd, addr, addrlen);
}

/* ---------------- 执行审计与复核 ---------------- */
static int path_allowed(const char *path) {
    /* 动态库目录: 与 Landlock EXECUTE 目录规则一致 */
    static const char *libdirs[] = {
        "/lib64/", "/usr/lib64/", "/usr/local/lib64/",
        "/usr/lib/x86_64-linux-gnu/", "/lib/x86_64-linux-gnu/",
        NULL,
    };
    for (int i = 0; libdirs[i]; i++)
        if (!strncmp(path, libdirs[i], strlen(libdirs[i]))) return 1;
    for (int i = 0; i < exec_allow_n; i++)
        if (!strcmp(path, exec_allow[i])) return 1;
    return 0;
}

int execve(const char *path, char *const argv[], char *const envp[]) {
    if (!real_execve) real_execve = (execve_fn)dlsym(RTLD_NEXT, "execve");
    for (int i = 0; i < exec_deny_n; i++) {
        if (!strcmp(path, exec_deny[i])) {
            audit("DENY execve", "%s (命中危险程序黑名单)", path);
            errno = EACCES;
            return -1;
        }
    }
    if (!path_allowed(path)) {
        audit("DENY execve", "%s (不在执行白名单, Landlock 将同样拒绝)", path);
        /* 交给内核 Landlock 权威判决(此处不越权放行) */
        errno = EACCES;
        return -1;
    }
    audit("ALLOW execve", "%s argv0=%s", path, argv[0] ? argv[0] : "?");
    return real_execve(path, argv, envp);
}

/* ---------------- 构造 ---------------- */
__attribute__((constructor)) static void interpose_init(void) {
    const char *logv = getenv("HEDWIG_LOG");
    if (logv && strcmp(logv, "-") != 0 && *logv)
        logf = fopen(logv, "a");
    else
        log_to_stderr = 1;
    load_policy();
}

__attribute__((destructor)) static void interpose_fini(void) {
    if (logf) fclose(logf);
}

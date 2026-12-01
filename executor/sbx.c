/* sbx.c - 进程级沙箱执行器 (hedwig 运行时)
 *
 * Linux 执行器的权限控制：
 *   1. Landlock LSM   : 文件系统最小权限(默认拒绝) - 内核强制, 无 TOCTOU
 *   2. Seccomp-BPF    : 危险系统调用黑名单 - 内核强制
 *   3. LD_PRELOAD 拦截器(interpose.so): 网络 connect/bind 白名单 + 执行日志
 *                       - 用户态补充(Landlock 网络在 6.7+ 才完整支持)
 *   4. PR_SET_NO_NEW_PRIVS: 禁止 setuid 提权, 规则全程不可撤销
 *
 * 规则为"默认拒绝 + 显式允许": 未在规则中的文件/网络/执行一律拒绝.
 *
 * 用法: sbx -r rules.json [-o log] [--no-seccomp] [--no-netfilter] -- CMD ARGS...
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <seccomp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "rule_json.h"

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444 /* x86_64 / aarch64 */
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif

#define LX_EXECUTE     (1ULL << 0)
#define LX_WRITE_FILE  (1ULL << 1)
#define LX_READ_FILE   (1ULL << 2)
#define LX_READ_DIR    (1ULL << 3)
#define LX_REMOVE_DIR  (1ULL << 4)
#define LX_REMOVE_FILE (1ULL << 5)
#define LX_MAKE_CHAR   (1ULL << 6)
#define LX_MAKE_DIR    (1ULL << 7)
#define LX_MAKE_REG    (1ULL << 8)
#define LX_MAKE_SOCK   (1ULL << 9)
#define LX_MAKE_FIFO   (1ULL << 10)
#define LX_MAKE_BLOCK  (1ULL << 11)
#define LX_MAKE_SYM    (1ULL << 12)
#define LX_TRUNCATE    (1ULL << 13)
#define LX_REFER       (1ULL << 14)

#define PR_SET_NO_NEW_PRIVS 38
#define LANDLOCK_CREATE_RULESET_VERSION 1
#define LANDLOCK_RULE_PATH_BENEATH 1

struct landlock_ruleset_attr { uint64_t handled_access_fs; };
struct landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

static const char *RULES_PATH = NULL;
static char RULES_STAGED[96] = "";
static const char *LOG_PATH = NULL;
static const char *INTERPOSE_PATH = NULL;
static int FLAG_SECCOMP = 1;
static int FLAG_NETFILTER = 1;
static int FLAG_VERBOSE = 0;

static void now_str(char *buf, size_t n) {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, n, "%Y-%m-%d %H:%M:%S", &tmv);
}

static void log_line(const char *fmt, ...) {
    char ts[32];
    now_str(ts, sizeof(ts));
    fprintf(stderr, "[%s][SBX] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
    if (LOG_PATH) {
        FILE *f = fopen(LOG_PATH, "a");
        if (f) {
            fprintf(f, "[%s][SBX] ", ts);
            va_start(ap, fmt);
            vfprintf(f, fmt, ap);
            va_end(ap);
            fputc('\n', f);
            fclose(f);
        }
    }
}

/* ====================================================================
 * 规则文件暂存
 * ================================================================== */
static int stage_rule_file(void) {
    /* 规则文件若位于挂载卷/gRPC-FUSE 等 Landlock 支持受限的文件系统上,
     * 沙箱进程将无法读取(实测 EACCES)。降权前先读到内存, 并复制到
     * /tmp(沙箱内受控目录), 后续 Landlock 规则与 HEDWIG_RULE 均指向副本。 */
    FILE *in = fopen(RULES_PATH, "rb");
    if (!in) { log_line("无法打开规则文件: %s", strerror(errno)); return -1; }
    fseek(in, 0, SEEK_END);
    long len = ftell(in);
    fseek(in, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)len + 1);
    if (fread(buf, 1, (size_t)len, in) != (size_t)len) { fclose(in); return -1; }
    fclose(in);
    buf[len] = '\0';

    snprintf(RULES_STAGED, sizeof(RULES_STAGED), "/tmp/hedwig-rule-%ld.json",
             (long)getpid());
    FILE *out = fopen(RULES_STAGED, "wb");
    if (!out) { log_line("无法暂存规则文件到 %s: %s", RULES_STAGED, strerror(errno)); return -1; }
    if (fwrite(buf, 1, (size_t)len, out) != (size_t)len) { fclose(out); return -1; }
    fclose(out);
    log_line("规则文件已暂存: %s (原始: %s)", RULES_STAGED, RULES_PATH);
    RULES_PATH = RULES_STAGED;
    return 0;
}

/* ====================================================================
 * Landlock: 文件系统最小权限
 * ================================================================== */
static int landlock_probe_abi(void) {
    long r = syscall(__NR_landlock_create_ruleset, NULL, 0,
                     LANDLOCK_CREATE_RULESET_VERSION);
    if (r < 0) {
        log_line("Landlock 不可用(内核版本过低或未启用): %s", strerror(errno));
        return 0;
    }
    return (int)r;
}

static uint64_t handled_mask(int abi) {
    uint64_t m = LX_EXECUTE | LX_WRITE_FILE | LX_READ_FILE | LX_READ_DIR |
                 LX_REMOVE_DIR | LX_REMOVE_FILE | LX_MAKE_CHAR | LX_MAKE_DIR |
                 LX_MAKE_REG | LX_MAKE_SOCK | LX_MAKE_FIFO | LX_MAKE_BLOCK |
                 LX_MAKE_SYM;
    if (abi >= 2) m |= LX_TRUNCATE;
    if (abi >= 3) m |= LX_REFER;
    return m;
}

static uint64_t access_to_mask(const char *access, const char *kind) {
    if (!strcmp(access, "read")) {
        return (strcmp(kind, "dir") == 0)
                   ? (LX_READ_DIR | LX_READ_FILE)
                   : LX_READ_FILE;
    }
    if (!strcmp(access, "read_exec")) {
        return (strcmp(kind, "dir") == 0)
                   ? (LX_READ_DIR | LX_READ_FILE | LX_EXECUTE)
                   : (LX_READ_FILE | LX_EXECUTE);
    }
    if (!strcmp(access, "exec") || !strcmp(access, "allow")) {
        return LX_EXECUTE;
    }
    if (!strcmp(access, "walk")) {
        /* 仅目录遍历(Landlock EXECUTE 作用于目录时即 sdescend);
           不授文件读/执行内容, 用于补齐父目录遍历链 */
        return LX_EXECUTE;
    }
    if (!strcmp(access, "write")) {
        if (strcmp(kind, "dir") == 0)
            return LX_WRITE_FILE | LX_MAKE_REG | LX_MAKE_DIR | LX_REMOVE_FILE |
                   LX_REMOVE_DIR | LX_MAKE_SYM | LX_MAKE_FIFO | LX_MAKE_SOCK |
                   LX_TRUNCATE | LX_REFER;
        return LX_WRITE_FILE | LX_TRUNCATE;
    }
    if (!strcmp(access, "read_write")) {
        /* 设备类文件(/dev/...): TRUNCATE 对特殊文件无意义且会被内核拒绝 */
        if (strcmp(kind, "dir") == 0)
            return LX_READ_DIR | LX_READ_FILE | LX_WRITE_FILE | LX_MAKE_REG |
                   LX_REMOVE_FILE | LX_MAKE_SYM | LX_TRUNCATE;
        return LX_READ_FILE | LX_WRITE_FILE;
    }
    return 0;
}

static int landlock_add_path(int ruleset_fd, uint64_t access, const char *path) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        log_line("规则路径打不开(跳过, 可能不存在): %s (%s)",
                 path, strerror(errno));
        return -1;
    }
    struct landlock_path_beneath_attr attr = {
        .allowed_access = access,
        .parent_fd = fd,
    };
    /* 注意: kernel 6.6 的 landlock_add_rule 第 4 参为 flags(必须 0);
     * kernel 6.11+ 将第 4 参改为 attr_size. 先按 6.6 语义传 0,
     * 若 EINVAL 再按 6.11+ 语义传 sizeof(attr). */
    int r = (int)syscall(__NR_landlock_add_rule, ruleset_fd,
                         LANDLOCK_RULE_PATH_BENEATH, &attr, 0);
    if (r != 0 && errno == EINVAL) {
        r = (int)syscall(__NR_landlock_add_rule, ruleset_fd,
                         LANDLOCK_RULE_PATH_BENEATH, &attr,
                         (__u32)sizeof(attr));
    }
    if (r != 0) {
        log_line("landlock_add_rule 失败: %s (%s)", path, strerror(errno));
        close(fd);
        return -1;
    }
    if (FLAG_VERBOSE)
        log_line("Landlock 规则: access=%#llx %s", (unsigned long long)access, path);
    close(fd);
    return 0;
}

static int setup_landlock(const struct json_object *root) {
    int abi = landlock_probe_abi();
    if (abi < 1) return -1;
    log_line("Landlock ABI = %d, 文件系统权限已接管(默认拒绝)", abi);

    struct landlock_ruleset_attr attr = {
        .handled_access_fs = handled_mask(abi),
    };
    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr,
                                  sizeof(attr), 0);
    if (ruleset_fd < 0) {
        log_line("landlock_create_ruleset 失败: %s", strerror(errno));
        return -1;
    }
    log_line("handled 权限掩码 = %#llx", (unsigned long long)attr.handled_access_fs);

    /* 文件系统规则 */
    const struct json_object *fs = rule_field(root, "filesystem");
    if (json_object_is_type(fs, json_type_array)) {
        for (size_t i = 0; i < rule_array_len(fs); i++) {
            struct json_object *e = json_object_array_get_idx(fs, i);
            const char *path = rule_string(rule_field(e, "path"));
            const char *access = rule_string(rule_field(e, "access"));
            const char *kind = rule_string(rule_field(e, "kind"));
            if (!path || !access || !kind) continue;
            uint64_t m = access_to_mask(access, kind);
            if (m) landlock_add_path(ruleset_fd, m, path);
        }
    }
    /* 可执行白名单
     * 注意: execve 会以 FMODE_READ|FMODE_EXEC 打开目标二进制,
     * Landlock 要求 READ_FILE|EXECUTE 同时具备(仅 EXECUTE 会被拒绝). */
    const struct json_object *ex = rule_field(root, "exec");
    const struct json_object *al = ex ? rule_field(ex, "allow") : NULL;
    if (json_object_is_type(al, json_type_array)) {
        for (size_t i = 0; i < rule_array_len(al); i++) {
            const char *p = rule_string(json_object_array_get_idx(al, i));
            if (p && *p)
                landlock_add_path(ruleset_fd, LX_READ_FILE | LX_EXECUTE, p);
        }
    }
    /* 拦截器自身(运行时信任组件) */
    if (INTERPOSE_PATH) {
        landlock_add_path(ruleset_fd, LX_READ_FILE | LX_EXECUTE, INTERPOSE_PATH);
        if (FLAG_NETFILTER) {
            Dl_info json_library;
            if (!dladdr((void *)json_object_from_file, &json_library) ||
                landlock_add_path(ruleset_fd, LX_READ_FILE, json_library.dli_fname) != 0) {
                log_line("无法加入拦截器的 json-c 依赖");
                close(ruleset_fd);
                return -1;
            }
        }
        char *dir = strdup(INTERPOSE_PATH);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = '\0';
            landlock_add_path(ruleset_fd, LX_READ_DIR | LX_READ_FILE, dir);
        }
        free(dir);
    }
    /* 规则文件自身(沙箱内进程读取策略需可读) */
    if (RULES_PATH) {
        landlock_add_path(ruleset_fd, LX_READ_FILE, RULES_PATH);
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        log_line("PR_SET_NO_NEW_PRIVS 设置失败: %s", strerror(errno));
        return -1;
    }
    if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) != 0) {
        log_line("landlock_restrict_self 失败: %s", strerror(errno));
        return -1;
    }
    log_line("Landlock 已不可逆生效: 文件系统访问受限(含全部子进程)");
    return 0;
}

/* ====================================================================
 * Seccomp-BPF: 危险系统调用黑名单
 * ================================================================== */
static int deny_syscall(scmp_filter_ctx filter, const char *name) {
    int number = seccomp_syscall_resolve_name(name);
    if (number == __NR_SCMP_ERROR) {
        log_line("未知 syscall 名, 忽略: %s", name);
        return 0;
    }
    return seccomp_rule_add(filter, SCMP_ACT_ERRNO(EPERM), number, 0);
}

static int setup_seccomp(const struct json_object *root) {
    /* 执行器常驻基线与规则文件中的拒绝项取并集。 */
    static const char *const baseline[] = {
        "ptrace", "mount", "umount2", "swapon", "swapoff",
        "reboot", "sethostname", "init_module", "delete_module", "quotactl",
        "chroot", "pivot_root", "acct", "kexec_load", "keyctl",
        "setns", "unshare", "perf_event_open", "name_to_handle_at", "open_by_handle_at",
        "finit_module", "kexec_file_load", "bpf",
    };
    scmp_filter_ctx filter = seccomp_init(SCMP_ACT_ALLOW);
    if (!filter) return -1;

    int rc = seccomp_attr_set(filter, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS);
    for (size_t i = 0; rc == 0 && i < sizeof(baseline) / sizeof(baseline[0]); i++)
        rc = deny_syscall(filter, baseline[i]);

    const struct json_object *denies = rule_field(root, "syscall_deny");
    for (size_t i = 0; rc == 0 && i < rule_array_len(denies); i++) {
        const char *name = rule_string(json_object_array_get_idx(denies, i));
        if (name && *name) rc = deny_syscall(filter, name);
    }
    if (rc == 0) rc = seccomp_load(filter);
    seccomp_release(filter);
    if (rc != 0) log_line("Seccomp 配置失败: %s", strerror(-rc));
    return rc;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "用法: %s -r rules.json [选项] -- CMD [ARGS...]\n"
            "  -r FILE        规则文件(custom JSON)\n"
            "  -o FILE        日志输出文件(默认 stderr)\n"
            "  -I PATH        interpose.so 路径(启用网络拦截)\n"
            "  --no-seccomp   关闭 seccomp 层\n"
            "  --no-netfilter 关闭网络拦截层\n"
            "  -v             详细日志\n",
            argv0);
}

int main(int argc, char **argv) {
    char *cmd0 = NULL;
    int cmd_argc = 0;   /* 子进程 argv 起始下标(命令行分隔符 -- 之后) */
    int i = 1;
    for (; i < argc; i++) {
        if (!strcmp(argv[i], "-r") && i + 1 < argc) RULES_PATH = argv[++i];
        else if (!strcmp(argv[i], "-o") && i + 1 < argc) LOG_PATH = argv[++i];
        else if (!strcmp(argv[i], "-I") && i + 1 < argc) INTERPOSE_PATH = argv[++i];
        else if (!strcmp(argv[i], "--no-seccomp")) FLAG_SECCOMP = 0;
        else if (!strcmp(argv[i], "--no-netfilter")) FLAG_NETFILTER = 0;
        else if (!strcmp(argv[i], "-v")) FLAG_VERBOSE = 1;
        else if (!strcmp(argv[i], "--")) {
            /* 容错: 跳过连续的分隔符(调用方可能重复传入 --) */
            while (i + 1 < argc && !strcmp(argv[i + 1], "--")) i++;
            cmd0 = argv[i + 1];
            cmd_argc = i + 1;   /* 子进程 argv 从 cmd0 开始 */
            break;
        }
        else { usage(argv[0]); return 2; }
    }
    if (!RULES_PATH || !cmd0) { usage(argv[0]); return 2; }

    log_line("hedwig 沙箱执行器启动");
    log_line("规则文件: %s", RULES_PATH);
    log_line("目标程序: %s", cmd0);

    /* 规则文件暂存到 /tmp(避免挂载卷文件系统上 Landlock 读取限制) */
    if (stage_rule_file() != 0) return 1;

    /* 读取规则 */
    struct json_object *root = rule_read(RULES_PATH);
    if (!root) { log_line("规则文件 JSON 解析失败"); return 1; }

    /* 网络拦截器环境变量(子进程继承) */
    if (FLAG_NETFILTER && INTERPOSE_PATH && access(INTERPOSE_PATH, R_OK) == 0) {
        setenv("HEDWIG_RULE", RULES_PATH, 1);
        setenv("HEDWIG_LOG", LOG_PATH ? LOG_PATH : "-", 1);
        const char *old = getenv("LD_PRELOAD");
        char *np = (char *)malloc((old ? strlen(old) : 0) + strlen(INTERPOSE_PATH) + 2);
        if (old && *old) { strcpy(np, INTERPOSE_PATH); strcat(np, " "); strcat(np, old); }
        else strcpy(np, INTERPOSE_PATH);
        setenv("LD_PRELOAD", np, 1);
        log_line("网络拦截器: %s (LD_PRELOAD)", INTERPOSE_PATH);
    } else if (FLAG_NETFILTER) {
        log_line("警告: 未指定拦截器路径, 网络层仅由规则文件约束的 seccomp 兜底");
    }

    /* 顺序: landlock -> seccomp -> exec */
    if (setup_landlock(root) != 0) {
        log_line("Landlock 初始化失败, 拒绝执行(失败关闭策略)");
        return 1;
    }
    if (FLAG_SECCOMP && setup_seccomp(root) != 0) {
        log_line("Seccomp 初始化失败, 拒绝执行(失败关闭策略)");
        return 1;
    }

    json_object_put(root);
    log_line("降权完成, 执行: %s", cmd0);
    execv(cmd0, &argv[cmd_argc]);
    /* execv 失败: 多半是 Landlock EXECUTE 拒绝(错误码 EACCES) */
    log_line("execve 失败: %s (errno=%d). 若为 EACCES, 说明目标二进制不在"
             "执行白名单或被 Landlock 默认拒绝",
             strerror(errno), errno);
    return 126;
}

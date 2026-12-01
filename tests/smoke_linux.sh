#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
hedwig=$(realpath -- "${1:-$repo/target/debug/hedwig}")
# 默认规则允许进程在 /tmp 写入拦截器审计日志。
work=$(mktemp -d /tmp/hedwig-smoke.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

cp "$repo/executor/"{Makefile,sbx.c,interpose.c,rule_json.h} .
make -s
cc -Wall -Wextra -Werror -x c -o demo - <<'C'
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(43210),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int blocked = bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == -1 && errno == EPERM;
    close(fd);
    if (!blocked) return 2;
    puts("loopback bind denied as expected");
    return 0;
}
C

"$hedwig" run --frontend=elf --sbx="$work/sbx" --interpose="$work/interpose.so" "$work/demo" "$work/demo"
grep -F '[SBX-NET] DENY bind 127.0.0.1:43210' audit.log
test "$(sqlite3 -readonly suggestions.sqlite3 \
    "SELECT count(*) FROM suggestions WHERE status = 'pending' AND json_extract(payload, '$.origin') = 'deny_blind';")" = 1

"$hedwig" report > report-readback.json
cmp report.json report-readback.json
# 编译报告的覆盖矩阵为空。对账后应有网络域条目。
jq -e '.coverage | any(.domain == "net")' report-readback.json >/dev/null
echo 'ELF execution, audit ticket, and report readback passed'

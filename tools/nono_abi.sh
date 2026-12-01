#!/usr/bin/env bash
set -euo pipefail

abi=
for info in /sys/kernel/security/landlock/abi_version /sys/kernel/security/landlock/abi; do
    if [[ -r $info ]] && read -r abi < "$info" && [[ $abi =~ ^[0-9]+$ ]]; then
        break
    fi
    abi=
done
if [[ -z $abi ]]; then
    IFS=.- read -r major minor _ <<< "$(uname -r)"
    if (( major > 6 || (major == 6 && minor >= 7) )); then
        abi=4
    fi
fi

case ${1-} in
    --probe)
        printf '%s\n' "${abi:-未知}"
        ;;
    --force-ports)
        shift
        cat -- "${1:?需要 nono profile 文件}"
        ;;
    -*) printf '未知选项 %s\n' "$1" >&2; exit 2 ;;
    *)
        profile=${1:?需要 nono profile 文件，或使用 --probe}
        if (( ${abi:-0} >= 4 )); then
            cat -- "$profile"
        else
            has_ports=$(jq '(.network.connect_port // [] | length) + (.network.listen_port // [] | length) > 0' < "$profile")
            if [[ $has_ports == true ]]; then
                printf '%s\n' '本机无法执行端口白名单，nono profile 改为整网阻断' >&2
                jq '.network |= (.block = true | .connect_port = [] | .listen_port = [])' < "$profile"
            else
                cat -- "$profile"
            fi
        fi
        ;;
esac

# hedwig

hedwig 是面向 Linux 的进程级沙箱规则生成工具。它从 ELF、Python、Shell、配置或工具调用记录中提取权限与证据，生成默认拒绝的规则和 JSON 报告。规则生成期间无需运行目标程序，也不调用大模型。执行后可以把审计记录与授权对账，并将越界观测写成待确认工单。

## Linux 快速开始

在已检出的仓库根目录运行。构建需要 Rust 1.90 或更新版本及本机 C 工具链。Ubuntu 或 Debian 可用 `sudo apt-get install build-essential` 安装 C 工具链。

```bash
cargo build --locked
hedwig_bin=$(realpath "${CARGO_TARGET_DIR:-target}/debug/hedwig")
example_dir=$(mktemp -d)
(
    cd "$example_dir"
    printf '%s\n' '{"tool":"read_file","input":{"path":"/etc/hosts"}}' > input.jsonl
    "$hedwig_bin" compile input.jsonl
    "$hedwig_bin" report
)
printf '示例产物目录 %s\n' "$example_dir"
```

`rules.json` 是沙箱规则，`report.json` 记录授权能力和诊断。示例只把工具调用记录作为输入。

## 执行 ELF 并核对审计

此示例需要支持且启用了 Landlock 和 Seccomp 的 Linux。Ubuntu 或 Debian 的额外依赖如下。其他发行版需要对应的 json-c 和 libseccomp 开发包，以及 `make`、`pkg-config`、`sqlite3` 和 `jq`。

```bash
sudo apt-get update
sudo apt-get install build-essential pkg-config libjson-c-dev libseccomp-dev sqlite3 jq
```

使用上一步构建的二进制，从仓库根目录运行。

```bash
bash tests/smoke_linux.sh "${CARGO_TARGET_DIR:-target}/debug/hedwig"
```

脚本在临时目录从源码构建 `sbx`、网络拦截器和一个小型 ELF 程序。程序尝试绑定本机回环端口，拦截结果写入 `audit.log`，对应工单写入 `suggestions.sqlite3`。脚本查询该工单，再用 `hedwig report` 读回并比对 `report.json`。成功时输出 `ELF execution, audit ticket, and report readback passed`，随后清理临时目录。

## 开发与验证

在 Linux 上运行以下检查。

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all
```

## 执行器源码

运行 ELF 示例以外的程序时，可用以下命令构建执行器。

```bash
make -C executor
```

用 `--sbx` 和 `--interpose` 指定生成的 `executor/sbx` 和 `executor/interpose.so`。`make -C executor install` 将两者安装到 `hedwig run` 默认查找的 `/opt/hedwig/bin/`。运行 `hedwig compile --help` 查看编译、执行、报告和 MCP 服务的用法。

按 [MIT 许可](LICENSE) 发布。

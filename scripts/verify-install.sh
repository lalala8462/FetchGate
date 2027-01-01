#!/bin/bash
if [[ $0 != "$BASH_SOURCE" ]]; then
    printf '%s\n' '请直接运行 ./verify-install.sh，不要使用 source。' >&2
    return 2
fi
set -eu
unset CDPATH BASH_ENV
dir=$(cd -P -- "$(/usr/bin/dirname -- "$0")" && pwd)
# 默认检查本地 CLI 及 Hook。仅把原终端的 Node 参数传给受检安装任务。
export FETCHGATE_VERIFY_NODE_OPTIONS="${NODE_OPTIONS-}" FETCHGATE_VERIFY_NODE_PATH="${NODE_PATH-}"
unset NODE_OPTIONS NODE_PATH
node=$(type -P node) || { printf '%s\n' '[FAIL] 请先安装 Linux 版 Node.js。' >&2; exit 1; }
exec "$node" "$dir/verify-install.cjs" "$@"

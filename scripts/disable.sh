#!/bin/bash
if [[ $0 != "$BASH_SOURCE" ]]; then
    printf '%s\n' '请直接运行 ./disable.sh，不要使用 source。' >&2
    return 2
fi
set -eu
unset CDPATH BASH_ENV
dir=$(cd -P -- "$(/usr/bin/dirname -- "$0")" && pwd)
if (( $# )); then
    printf '%s\n' '用法 ./disable.sh' >&2
    exit 2
fi
# 仅解除用户的 Bash 托管路径。
exec /bin/bash "$dir/install.sh" --disable

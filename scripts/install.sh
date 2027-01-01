#!/bin/bash
# 安装显式 fetchgate 命令，保留 npm 和 npx 的原生命令路径。
if [[ $0 != "$BASH_SOURCE" ]]; then
    printf '%s\n' '请直接运行 ./install.sh，不要使用 source。' >&2
    return 2
fi
set -euo pipefail
umask 077
readonly root=/opt/fetchgate
readonly admin_uid=0
readonly original_path=$PATH
export PATH=/usr/bin:/bin
unset NODE_OPTIONS NODE_PATH BASH_ENV CDPATH GLOBIGNORE

fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
admin() { /usr/bin/sudo -- "$@"; }

# 不在 sudo 环境中运行 node、npm 或解压目录中的程序。
check_tools() {
    local entry node cli dirs tool first
    [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail '安装包仅支持 Linux x86_64。'
    # 只读取原生 npm 的版本文件，不执行 PATH 中待核对的 npm 或 npx。
    IFS=: read -ra dirs <<< "$original_path"
    local PATH=''
    for entry in "${dirs[@]}"; do
        [[ $entry == /* ]] || continue
        PATH+="${PATH:+:}$entry"
    done
    # 提醒使用者检查原生命令能否直接运行，保留原始启动器。
    for tool in npm npx; do
        entry=$(type -P "$tool") || continue
        [[ -f $entry && -r $entry ]] || continue
        LC_ALL=C IFS= read -r -n 256 first < "$entry" || continue
        if [[ $first == '#!'*$'\r' ]]; then
            printf '[提醒] 原生 %s 启动行含 Windows 换行 (CRLF)，直接运行可能失败。请切换到 Linux 版 npm。安装脚本不会改写原文件。\n' "$tool" >&2
        fi
    done
    node=$(type -P node) || fail '请先安装 Linux 版 Node.js。'
    node=$(/usr/bin/readlink -f -- "$node")
    cli="${node%/*}/node_modules/npm/bin/npm-cli.js"
    if [[ ! -f $cli ]]; then
        cli=$(type -P npm) || fail '请先安装 Linux 版 npm。'
    fi
    cli=$(/usr/bin/readlink -f -- "$cli")
    [[ -f $cli && $cli == */npm-cli.js ]] || fail '原生 npm 入口需要能解析到 npm-cli.js。'
    native_version=$("$node" -p '
        const p = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
        if (process.platform !== "linux" || p.name !== "npm" || typeof p.version !== "string" ||
            !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(p.version)) process.exit(1);
        p.version' "${cli%/*}/../package.json" 2>/dev/null) || fail '无法确认 Linux 版 npm 的版本信息，请检查 Node.js 和 npm 的安装。'
    native_path=$PATH
}

protected() {
    local target=$1 mode
    [[ ! -L $target ]] || fail "拒绝使用符号链接 $target"
    [[ $(stat -c %u -- "$target") == "$admin_uid" ]] || fail "需由管理员持有 $target"
    mode=$(stat -c %a -- "$target")
    (( (8#$mode & 0022) == 0 )) || fail "其他账号可修改 $target，请先核对权限。"
}

# 用当前用户验证候选程序和既有策略。安装过程中不运行旧版副本。
verify_program() {
    local file=$1 policy=$2 expected=$3 version
    [[ $(sha256sum -- "$file") == "$expected  $file" ]] || fail "程序摘要不符 $file"
    version=$(PATH="$native_path" "$file" --policy "$policy" setup-npm-version 2>/dev/null) ||
        fail 'FetchGate 验证失败，请检查原生 npm 和执行权限，按新版策略示例核对仓库和私有包白名单。'
    [[ $version == "$native_version" ]] || fail 'npm 版本与原生 npm 不一致，请核对 PATH 中的 Node.js 和 npm。'
}

# 管理员仅写入固定目标，安装源由普通用户打开。首次安装先验证整套文件，再启用目录。
stage_program() {
    admin /usr/bin/tee "$1/fetchgate" < ./fetchgate >/dev/null
    admin /usr/bin/chmod 0755 "$1/fetchgate" "$1"
}

upgrade_program() (
    local expected=$1 stage
    stage=$(admin /usr/bin/mktemp -d "$root/.upgrade.XXXXXXXX")
    stage_program "$stage"
    verify_program "$stage/fetchgate" "$root/trusted-policy.json" "$expected"
    admin /usr/bin/ln -- "$root/fetchgate" "$stage/previous"
    admin /usr/bin/mv -T -- "$stage/fetchgate" "$root/fetchgate"
    rollback() {
        trap - EXIT
        admin /usr/bin/mv -T -- "$stage/previous" "$root/fetchgate" || fail "未能恢复旧程序，请管理员检查 $stage。"
        fail '升级未完成，已恢复旧程序。'
    }
    trap rollback EXIT
    verify_program "$root/fetchgate" "$root/trusted-policy.json" "$expected"
    trap - EXIT
    admin /usr/bin/chmod 0700 "$stage"
    printf '已升级 FetchGate，原策略和白名单保留，旧程序备份在 %s。\n' "$stage"
    printf '%s\n' '请核对 skipPackages 中的私有包白名单。'
)

deploy() {
    local expected file candidates policy answer stage
    for file in SHA256SUMS.txt fetchgate install.sh disable.sh verify-install.sh verify-install.cjs hooks.example.json; do
        [[ -f $file && ! -L $file ]] || fail "请完整解压 Linux 发行包，需保留 $file。"
    done
    sha256sum --strict --check --quiet SHA256SUMS.txt || fail '发行包摘要不符，请重新核对下载文件。'
    expected=$(awk '$2=="fetchgate" {print $1}' SHA256SUMS.txt)
    [[ $expected =~ ^[0-9a-f]{64}$ && $(sha256sum fetchgate) == "$expected  fetchgate" ]] ||
        fail '主程序缺少唯一有效的摘要。'
    protected /opt
    if [[ ! -e $root && ! -L $root ]]; then
        [[ -x /usr/bin/sudo ]] || fail '首次安装需要 sudo，请联系管理员。'
        candidates=$(PATH="$native_path" ./fetchgate setup-registries) || fail '无法读取本机 npm 仓库，请检查 npm 配置及仓库地址。'
        policy=$(./fetchgate setup-policy <<< "$candidates") || fail '仓库地址校验失败。'
        printf '%s\n' "以上仓库将写入 $root/trusted-policy.json，供本机用户共用。" \
            '通过 FetchGate 安装时向 OSV 查询未排除包的名称和版本，包括公司镜像中的开源包。' \
            '默认保留安装脚本，请仅在可信项目中使用。私有包请先设置 skipPackages。'
        printf '确认以上仓库并继续安装？[y/N] '
        IFS= read -r answer && [[ $answer == [Yy] ]] || fail '未确认仓库，已取消安装。'
        stage=$(admin /usr/bin/mktemp -d "${root%/*}/.fetchgate.XXXXXXXX")
        stage_program "$stage"
        admin /usr/bin/tee "$stage/trusted-policy.json" >/dev/null <<< "$policy"
        admin /usr/bin/chmod 0644 "$stage/trusted-policy.json"
        verify_program "$stage/fetchgate" "$stage/trusted-policy.json" "$expected"
        admin /usr/bin/mv -Tn -- "$stage" "$root"
        [[ ! -e $stage ]] || fail '安装目录已由其他操作创建，未覆盖，请重新运行。'
        return
    fi
    [[ -d $root && -r $root && -x $root ]] || fail "安装目录不可读，请管理员核对 $root"
    protected "$root"
    exec 8<"$root"
    flock -n 8 || fail '其他账号正在更新安装，请稍后重试。'
    for file in "$root"/{npm,npx}; do
        [[ ! -e $file && ! -L $file ]] || fail "安装目录含包管理器同名文件，未加入 PATH：$file"
    done
    file="$root/fetchgate"
    [[ -f $file && -x $file && ! -u $file && ! -g $file ]] || fail "程序缺失、不可执行或权限异常 $file"
    protected "$file"
    policy="$root/trusted-policy.json"
    [[ -f $policy && -r $policy ]] || fail '原策略缺失或不可读，请管理员恢复。'
    protected "$policy"
    if [[ $(sha256sum -- "$file") == "$expected  $file" ]]; then
        verify_program "$file" "$policy" "$expected"
    else
        upgrade_program "$expected"
    fi
}

# 只匹配完整的托管段，拒绝手工修改的标记和其他手动配置，避免误删。
configure_bash() {
    local action=$1 rc="$HOME/.bashrc" before='' after block temp existed=0
    block=$(printf '%s\n' '' '# >>> FetchGate >>>' \
        "if [[ \$- == *i* && :\$PATH: != *\":$root:\"* ]]; then" \
        "    export PATH=\"$root:\$PATH\"" 'fi' '# <<< FetchGate <<<')
    block+=$'\n'
    [[ $HOME == /* && -d $HOME && -O $HOME ]] || fail '请使用自己的 HOME 目录。'
    command -v flock >/dev/null || fail '请先安装提供 flock 的 util-linux。'
    command -v cmp >/dev/null || fail '请先安装提供 cmp 的 diffutils。'
    exec 9<"$HOME"
    flock -n 9 || fail '用户配置正在被修改，请稍后重试。'
    if [[ -e $rc || -L $rc ]]; then
        [[ ! -L $rc && -f $rc && -O $rc && -w $rc && -r $rc && $(stat -c %h -- "$rc") == 1 ]] ||
            fail '请先核对 ~/.bashrc 的链接、所有者及读写权限。'
        existed=1
        if IFS= read -r -d '' before < "$rc"; then fail '~/.bashrc 含有二进制内容。'; fi
    fi
    after=$before
    if [[ $before == *"$block"* ]]; then
        local left=${before%%"$block"*} right=${before#*"$block"}
        after="$left$right"
        # 原文件末尾可能没有换行。解除时仍须把后来追加的配置与原末行隔开。
        if [[ $action == disable && -n $left && -n $right && $left != *$'\n' && $right != $'\n'* ]]; then
            after="$left"$'\n'"$right"
        fi
    fi
    if [[ $after == *'# >>> FetchGate >>>'* || $after == *'# <<< FetchGate <<<'* ]]; then
        fail '~/.bashrc 有手动或不完整的 FetchGate 配置，未改动，请先核对。'
    fi
    if [[ $action == install ]]; then
        if [[ $before == "$after" ]]; then after="$before$block"; else after="$left$block$right"; fi
    fi
    if [[ $before != "$after" ]]; then
        printf '%s' "$after" | /bin/bash --noprofile --norc -n ||
            fail 'Bash 语法检查未通过，原文件保持不变。'
    fi
    if [[ $action == install ]]; then
        local native_path native_version
        check_tools
        deploy
    fi
    [[ $before != "$after" ]] || return 0
    temp=$(mktemp "$HOME/.fetchgate-bashrc.XXXXXXXX")
    printf '%s' "$after" > "$temp"
    if (( existed )); then
        chmod --reference="$rc" "$temp"
        [[ ! -L $rc ]] && cmp -s "$rc" <(printf '%s' "$before") ||
            fail '操作期间 ~/.bashrc 发生变化，请核对后重试。'
    else
        [[ ! -e $rc && ! -L $rc ]] || fail '操作期间 ~/.bashrc 已创建，请核对后重试。'
    fi
    mv -T -- "$temp" "$rc"
}

(( EUID != 0 )) || fail '请用实际使用 npm 的普通账号运行本脚本，不要在脚本前加 sudo。'
cd -P -- "$(dirname -- "$0")"
if (( $# == 0 )); then
    configure_bash install
    printf '%s\n' "已安装到 $root，已为当前用户配置 Bash。" \
        '请重新打开终端，运行 fetchgate install、add、update 或 ci。直接运行 npm、npx 将使用原生程序。' \
        '请返回解压目录运行 ./verify-install.sh，AI 工具可参考 hooks.example.json 手动启用 Hook。'
elif (( $# == 1 )) && [[ $1 == --disable ]]; then
    configure_bash disable
    printf '%s\n' '已从当前用户的 Bash 移除 FetchGate 托管路径，程序、策略和单独配置的 AI Hook 保留。请重开终端。'
else
    printf '%s\n' '用法 ./install.sh 或 ./disable.sh' >&2
    exit 2
fi

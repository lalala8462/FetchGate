#!/bin/bash
# 用解压后的脚本测试安装和 Bash 开关。仅在临时副本中映射系统目录及管理员身份。
set -euo pipefail
umask 077
unset CDPATH BASH_ENV NODE_OPTIONS NODE_PATH npm_config_registry NPM_CONFIG_REGISTRY
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
(( EUID != 0 )) || fail '请用普通账号运行隔离测试。'
[[ $# == 1 || ( $# == 2 && $2 == --online ) ]] ||
    fail '用法 bash tests/linux-path.sh dist/fetchgate-linux-amd64.tar.gz [--online]'
archive=$(readlink -f -- "$1")
prepare="$(dirname -- "$(readlink -f -- "$0")")/prepare-linux-npm.cjs"
native_npm=$(type -P npm) || fail '请准备原生 npm。'
work=$(mktemp -d /tmp/fg-linux.XXXXXXXX)
export HOME="$work/home" pkg="$work/解压 目录" fg="$work/opt/fetchgate" TMPDIR="$work"
mkdir "$HOME" "$pkg" "$work/opt" "$work/项目"
cd "$pkg"
tar -xzf "$archive" --no-same-owner
sha256sum --strict --quiet -c SHA256SUMS.txt
for file in install.sh verify-install.sh disable.sh; do
    [[ -x $file ]] || fail "$file 缺可执行权限"
    /bin/bash -n "$file"
done
[[ -x fetchgate && -s 操作说明.txt && -s verify-install.cjs && -s LICENSE && -s LICENSE-Go ]]
printf '%s\n' '[通过] Linux 包内摘要、权限、脚本语法和说明。'

# 不使用 sudo，不触碰 /opt 或实际用户的启动文件。若实现变化，必须先核对替换结果。
cp install.sh "$work/original.sh"
sed -e "s|^readonly root=/opt/fetchgate$|readonly root=$fg|" \
    -e "s|^readonly admin_uid=0$|readonly admin_uid=$EUID|" \
    -e "s|^    protected /opt$|    protected $work/opt|" \
    -e 's|/usr/bin/sudo -- ||' "$work/original.sh" > install.sh
grep -Fxq "readonly root=$fg" install.sh
grep -Fxq "readonly admin_uid=$EUID" install.sh
grep -Fxq "    protected $work/opt" install.sh
grep -Fxq 'admin() { "$@"; }' install.sh
if grep -Eq '=/opt/|/usr/bin/sudo --|protected /opt|/usr/bin/systemctl|/etc/systemd|=/proc' install.sh; then fail '测试目录映射失败'; fi
manifest() {
    sha256sum 操作说明.txt fetchgate install.sh verify-install.sh disable.sh verify-install.cjs hooks.example.json LICENSE LICENSE-Go > SHA256SUMS.txt
}
manifest
cd "$work/项目"
rc="$HOME/.bashrc"
policy="$fg/trusted-policy.json"
printf '%s' 'export FG_ORIGINAL="保留空格  "' > "$rc"
chmod 640 "$rc"
cp "$rc" "$work/before"
expected_fail() {
    local status=0 pattern=$1
    shift
    "$@" >"$work/failure" 2>&1 || status=$?
    if [[ $status != 1 ]] || ! grep -Fq "$pattern" "$work/failure"; then
        cat "$work/failure" >&2
        fail "应退出 1 并提示 $pattern，实际退出 $status"
    fi
}
shell_run() {
    /bin/bash --noprofile --rcfile "$rc" -ic "$1" </dev/null 2>"$work/interactive.log" ||
        { local status=$?; cat "$work/interactive.log" >&2; return "$status"; }
}
# 同时覆盖两个启动行、原始只读文件、正文 CRLF 和重复执行保护。
fixture="$work/原始 npm"
mkdir -p "$fixture/bin"
printf '%s\n' '{"name":"npm","version":"10.9.2"}' > "$fixture/package.json"
for tool in npm npx; do
    printf '#!/usr/bin/env node\r\n// %s\r\n' "$tool" > "$fixture/bin/$tool-cli.js"
    chmod 500 "$fixture/bin/$tool-cli.js"
done
[[ $(node "$prepare" "$fixture/bin/npm-cli.js" "$work/fixed") == 10.9.2 ]]
expected_fail 'EEXIST' node "$prepare" "$fixture/bin/npm-cli.js" "$work/fixed"
for tool in npm npx; do
    cmp "$fixture/bin/$tool-cli.js" <(printf '#!/usr/bin/env node\r\n// %s\r\n' "$tool")
    cmp "$work/fixed/bin/$tool" <(printf '#!/usr/bin/env node\n// %s\r\n' "$tool")
done
printf '%s\n' '[通过] 只修正副本中 npm、npx 的启动行，不改来源或脚本正文。'

# 直接验证两个原生命令，避免 PATH 中的其他版本或包装器掩盖启动问题。
expected_version=$(node "$prepare" "$native_npm" "$work/tools")
export expected_version
export PATH="$work/tools/bin:$PATH" FG_TEST_BIN="$work/tools/bin"
check_native() {
    shell_run 'set -e; for t in npm npx; do
        [[ $(command -v "$t") == "$FG_TEST_BIN/$t" ]]
        [[ $(npm_config_offline=true npm_config_update_notifier=false "$t" --version) == "$expected_version" ]]
    done'
    printf '[通过] 原生 npm 和 npx 均为 %s。\n' "$expected_version"
}
check_native

# 启动文件无法解析时，不应先部署系统文件。
printf 'if true; then\n' > "$rc"
expected_fail '语法检查未通过' "$pkg/install.sh"
[[ ! -e $fg ]]
cp "$work/before" "$rc"
# 模拟存在同名可执行文件，安装前不能运行它。
mkdir "$work/fake"
printf '%s\n' '#!/bin/bash' 'touch "$HOME/npm-ran"' > "$work/fake/npm"
chmod 755 "$work/fake/npm"
expected_fail 'npm-cli.js' env PATH="$work/fake:$PATH" "$pkg/install.sh"
[[ ! -e $HOME/npm-ran && ! -e $fg ]]
cp "$pkg/SHA256SUMS.txt" "$work/good"
printf '%064d  fetchgate\n' 0 >> "$pkg/SHA256SUMS.txt"
expected_fail '摘要不符' "$pkg/install.sh"
cp "$work/good" "$pkg/SHA256SUMS.txt"
cmp "$rc" "$work/before"
[[ ! -e $fg ]]
printf '%s\n' '[通过] 拒绝未知 npm 入口和错误的包内摘要，未写入安装目录。'

# 项目与安装目录的配置都不能进入候选；拒绝或无输入不能留下安装文件。
printf 'registry=https://mirror.example.invalid/npm\n@corp:registry=https://scope.example.invalid/repo/\n' > "$HOME/.npmrc"
printf 'registry=https://project.example.invalid/\n' > .npmrc
printf 'registry=https://setup.example.invalid/\n' > "$pkg/.npmrc"
expected_fail '未确认仓库' "$pkg/install.sh" <<< n
expected_fail '未确认仓库' "$pkg/install.sh" </dev/null
[[ ! -e $fg ]]
cmp "$rc" "$work/before"
"$pkg/install.sh" <<< y
# 模拟已有的原生入口带 CRLF。安装器只提示，不运行或重写这些脚本。
mkdir "$work/broken"
for tool in npm npx; do
    ln -s "$fixture/bin/$tool-cli.js" "$work/broken/$tool"
done
PATH="$work/broken:$PATH" "$pkg/install.sh" >"$work/diagnostic" 2>&1 ||
    { cat "$work/diagnostic" >&2; fail '原生入口诊断失败'; }
for tool in npm npx; do
    grep -Fq "原生 $tool 启动行含 Windows 换行 (CRLF)" "$work/diagnostic"
    cmp "$fixture/bin/$tool-cli.js" <(printf '#!/usr/bin/env node\r\n// %s\r\n' "$tool")
done
printf '%s\n' '[通过] Linux 安装器识别 npm 和 npx 的 CRLF 启动行，保留原生文件。'
cmp "$fg/fetchgate" "$pkg/fetchgate"
[[ -x $fg/fetchgate && ! -L $fg/fetchgate && ! -e $fg/wrappers ]]
[[ $(stat -c %a "$rc") == 640 && $(stat -c %a "$policy") == 644 ]]
node -e '
    const p = require(process.argv[1]);
    if (p.version !== "local-v4" || p.registry !== "https://mirror.example.invalid/npm/" ||
        p.scopeRegistries["@corp"] !== "https://scope.example.invalid/repo/" ||
        p.onlinePublic !== true ||
        p.skipPackages.length || p.records || p.registries) process.exit(1);' "$policy"
shell_run 'set -e; [[ $FG_ORIGINAL == "保留空格  " && $(command -v fetchgate) == "$fg/fetchgate" ]]
    [[ $(fetchgate setup-npm-version) == "$expected_version" ]]'
check_native
/bin/bash --noprofile --norc -c '. "$HOME/.bashrc"; [[ :$PATH: != *":$fg:"* ]]'
printf '%s\n' '[通过] 仅提供 fetchgate 命令，npm 和 npx 路径不变，非交互式启动不注入路径。'
# 独立测试空项目安装与模拟 Hook，临时目录和策略均位于隔离环境。
mkdir "$work/verify"
env -i HOME="$HOME" TMPDIR="$work" PATH="$fg:$PATH" NO_PROXY='*.unrelated.invalid' NODE_OPTIONS='--enable-source-maps --max-old-space-size=4096' \
    NODE_PATH="$work/extra modules" NODE_TLS_REJECT_UNAUTHORIZED=1 node - "$pkg/verify-install.cjs" "$fg" "$work/verify" <<'NODE'
const [, , script, root, tmp] = process.argv;
process.exitCode = require(script).verifyCLI(root, tmp, {online: false});
NODE
expected_fail 'node-environment-override' env -i HOME="$HOME" TMPDIR="$work" PATH="$fg:$PATH" \
    NODE_OPTIONS='--require=/does-not-exist.cjs' "$pkg/verify-install.sh" --root "$fg"
expected_fail 'node-tls-verification-disabled' env -i HOME="$HOME" TMPDIR="$work" PATH="$fg:$PATH" \
    NODE_TLS_REJECT_UNAUTHORIZED=0 "$pkg/verify-install.sh" --root "$fg"
if [[ ${2:-} == --online ]]; then
    shell_run '"$pkg/verify-install.sh" --root "$fg"'
fi
# 用禁止外查的策略区分默认联网验收与显式离线验收。
sed 's/"onlinePublic": true/"onlinePublic": false/' "$policy" > "$fg/offline.json"
status=0
"$pkg/verify-install.sh" --root "$fg" --cli-only --policy "$fg/offline.json" > "$work/partial" || status=$?
[[ $status == 2 ]] && grep -F '[部分通过]' "$work/partial" || fail '关闭正式策略的外查后应返回 2'
"$pkg/verify-install.sh" --root "$fg" --cli-only --policy "$fg/offline.json" --offline > "$work/local"
grep -F '离线验收通过' "$work/local" || fail '离线验收应明确提示未验证 OSV'

# 重复安装须保留自定义策略、用户在托管段之后写入的配置以及原文件的权限。
node -e '
    const p = require(process.argv[1]);
    p.version="my-policy";
    p.skipPackages=["@corp/*","corp-helper@1.2.3"];
    console.log(JSON.stringify(p, null, 4));' "$policy" > "$work/preserved"
cp "$work/preserved" "$policy"
printf 'export FG_APPENDED=value\n' >> "$rc"
cp "$rc" "$work/active"
shell_run '"$pkg/install.sh"'
cmp "$rc" "$work/active"
[[ $(grep -Fc '# >>> FetchGate >>>' "$rc") == 1 ]]
"$pkg/disable.sh"
"$pkg/disable.sh"
printf '\nexport FG_APPENDED=value\n' >> "$work/before"
cmp "$rc" "$work/before"
[[ $(stat -c %a "$rc") == 640 ]]
check_native
expected_fail 'fetchgate 未在当前 PATH' "$pkg/verify-install.sh" --root "$fg"
"$pkg/install.sh"
cmp "$policy" "$work/preserved"
printf '%s\n' '[通过] 重复安装、解除、关闭后验收失败、再开启，保留个人配置和策略。'

# 升级只替换主程序，验证失败应保持原配置。
cp "$rc" "$work/active"
printf '%s\n' '#!/bin/bash' 'touch "$HOME/old-ran"; exit 1' > "$work/old"
install -m 0755 "$work/old" "$fg/fetchgate"
printf '%s\n' '{"invalid":true}' > "$policy"
expected_fail '验证失败' "$pkg/install.sh"
cmp "$work/old" "$fg/fetchgate"
[[ ! -e $HOME/old-ran ]]
cmp "$rc" "$work/active"
cmp "$policy" <(printf '%s\n' '{"invalid":true}')
cp "$work/preserved" "$policy"
"$pkg/install.sh" </dev/null > "$work/upgraded"
grep -q '已升级' "$work/upgraded"
cmp "$pkg/fetchgate" "$fg/fetchgate"
[[ ! -e $HOME/old-ran ]]
cmp "$work/preserved" "$policy"
cmp "$rc" "$work/active"
check_native
printf '%s\n' '[通过] Linux 升级和失败保护，配置和白名单原字节保留。'

cp "$rc" "$work/active"
printf '\n# >>> FetchGate >>>\n' >> "$rc"
cp "$rc" "$work/conflict"
expected_fail '不完整' "$pkg/disable.sh"
cmp "$rc" "$work/conflict"
mkdir "$work/other"
ln -s "$rc" "$work/other/.bashrc"
expected_fail '链接' env HOME="$work/other" "$pkg/install.sh"
cmp "$rc" "$work/conflict"
cp "$work/active" "$rc"
"$pkg/disable.sh"
cp "$rc" "$work/inactive"
chmod 777 "$fg"
expected_fail '其他账号可修改' "$pkg/install.sh"
chmod 755 "$fg"
chmod 777 "$fg/fetchgate"
expected_fail '其他账号可修改' "$pkg/install.sh"
chmod 755 "$fg/fetchgate"
cmp "$rc" "$work/inactive"
cmp "$policy" "$work/preserved"
printf '%s\n' '[通过] 拒绝异常配置段、启动文件链接、可写安装目录和可被改写的主程序。'

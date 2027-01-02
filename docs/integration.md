# FetchGate 接入指南

人工、AI 和 Jenkins 都使用同一个 FetchGate 程序和同一套下载规则。安装和白名单示例见 [README](../README.md)。本文以默认安装路径为例。

## 人工操作

在有 `package.json` 的项目根目录运行，下列命令按需要选用。

~~~sh
fetchgate install
fetchgate add -D axios@^1
fetchgate add -w client lodash
fetchgate update axios
fetchgate ci --omit=dev
~~~

只支持 npm 项目。工作区从仓库根目录用 `-w` 选择。安装时请切换到项目根目录，不支持用 `--prefix`、`-C` 或全局选项改写目标目录。开发、构建和测试使用原生 `npm run build`、`npm test` 等命令。生命周期脚本遵循 npm 配置。需要检测的嵌套安装应拆成单独的显式步骤。

程序默认读取同目录 `trusted-policy.json`。指定策略时使用 `fetchgate --policy /受信目录/策略.json ci`。程序和策略均放在业务项目外。`--timeout 30m` 可限制整次执行时间，默认不限时。`--events` 将开始和结束事件写入标准错误。FetchGate 选项放在操作名之前，npm 参数放在操作名之后。

<a id="hook"></a>
## AI 调用前改写

### Codex

1. 打开安装包中的 `hooks.example.json`，或查看[仓库示例](../examples/hooks.example.json)。核对程序及策略绝对路径。Windows 使用 `commandWindows`，Linux 使用 `command`。
2. 将示例中的规则合并到用户级 `$CODEX_HOME/hooks.json` 的 `hooks.PreToolUse` 数组，保留其他规则。默认位置是 Windows 的 `%USERPROFILE%\.codex\hooks.json` 或 Linux 的 `~/.codex/hooks.json`。同一条规则只注册一次。
3. 在 Codex CLI 使用 `/hooks` 查看和信任该规则，定义变化后重新核对。详见 [Codex Hooks 文档](https://learn.chatgpt.com/docs/hooks)。

### Claude Code

在用户级 `~/.claude/settings.json` 中合并以下规则。按实际安装路径调整。Claude 使用 `hook --claude`，改写后继续交由宿主处理权限。不要直接复用 Codex 的返回协议。详见 [Claude Code Hooks 文档](https://code.claude.com/docs/en/hooks#pretooluse-decision-control)。

~~~json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^(Bash|PowerShell)$",
      "hooks": [{
        "type": "command",
        "command": "/opt/fetchgate/fetchgate hook --claude",
        "timeout": 5
      }]
    }]
  }
}
~~~

Windows 的 Claude Code 可在上面的命令对象中增加 `"shell": "powershell"`，并将 `command` 改为 `"& 'C:\\ProgramData\\FetchGate\\fetchgate.exe' hook --claude"`。

### 如何确认改写生效

在没有依赖的临时项目中让 AI 单独运行 `npm install --ignore-scripts`。核对工具输入是否已替换为受信的 FetchGate 程序和策略绝对路径。查询 npm 版本和运行项目脚本都不会触发改写。

| AI 调用 | 处理 |
|---|---|
| `npm i -D axios` | 改为 `fetchgate install -D axios` |
| `npm add lodash`、`npm update lodash` | 改为 `fetchgate add lodash`、`fetchgate update lodash` |
| `npm --silent ci` | 改为 `fetchgate ci --silent` |
| `npm run build`、`npm test`、`npm view`、`npx` | 保留原生命令 |
| 已使用同一程序和策略的受信绝对命令 | 不重复改写 |
| Yarn 等其他包管理器 | 不处理，不提供检测 |

Hook 读取 JSON 并返回 `updatedInput`，自身不执行安装。支持独立字面命令及部分单次切换子目录的写法，识别到不能安全改写的安装管道、重定向或复合命令时要求拆开。建议使用工具的工作目录参数。默认启用改写，受信策略中设置 `hookRewrite` 为 `false` 可拒绝需要改写的安装调用。

未安装、未信任或不支持改写的宿主可能直接执行原命令。未匹配的工具、脚本内部调用、动态拼接以及脱离宿主执行的命令不保证受保护。安装器不写入用户的 AI 配置。关闭 PATH 不会禁用已配置绝对路径的 Hook，需要在宿主中单独停用。

<a id="jenkins"></a>
## Jenkins

在实际运行安装命令的节点安装 FetchGate。使用构建账号验证 Node、npm、仓库和策略。非交互任务直接调用绝对路径，无需修改 systemd、绑定 Git 提交或申请每个项目的执行授权。

~~~groovy
stage('安装依赖') {
    steps {
        sh '/opt/fetchgate/fetchgate ci'
    }
}
stage('构建') {
    steps {
        sh 'npm run build'
    }
}
~~~

Windows 节点可使用 `bat '"%ProgramData%\\FetchGate\\fetchgate.exe" ci'`。没有 npm 锁文件时按项目原有流程使用 `fetchgate install`。报告位于执行账号的本地缓存目录，包含依赖信息，勿直接发布到外部日志。

| 退出码 | 含义 |
|---|---|
| 0 | 允许，可能伴有警告 |
| 10 | 拒绝，查看命中规则 |
| 11 | 暂停，只有明确提示可重新执行的风险适用十分钟规则 |
| 12 | 配置或检测异常 |
| 13 | npm 或安装生命周期脚本失败，请看原始错误 |

不要给安装步骤套无条件的 `retry`。同账号、目录、策略和完整安装命令的重跑可能接受已经提示的高危或断网风险。需要复核时请先查看明细。

<a id="upgrade"></a>
## 升级、关闭和排障

使用当前格式的策略时，结束运行中的安装任务，直接运行新版安装脚本。程序变化时安装器会备份旧程序，原策略和白名单保持不变。

### 从命令包装版一次性迁移

1. 暂停相关构建，备份旧程序和 `trusted-policy.json`。用旧版关闭命令包装，检查系统和用户 PATH、终端启动脚本及别名。新版安装器只维护 FetchGate 命令目录。
2. 由管理员按[策略示例](../examples/policy.example.json)准备新策略。保留原主仓库 `registry` 和 `onlinePublic` 设置，仓库地址以斜杠结尾。按 npm 实际的作用域路由配置 `scopeRegistries`。旧 `registries` 列表不能直接复制，npm 官网的默认地址按主仓库路由处理。
3. 将 `privatePackages` 与已有的 `skipPackages` 合并去重，逐项确认包名、作用域或指定版本。保留适用的 `registryCAFile`、`denyRules`、`hookRewrite`。旧 `records` 等规则如有内容，先核对用途，确认替代方式后再切换。移除 `mode`、`autoCheckRegistryPackages` 等旧字段，使用当前策略版本 `local-v4`。保留文件权限并保存为 UTF-8 无 BOM。
4. Windows 运行 `install.cmd`，Linux 使用日常账号运行 `./install.sh`。若从管理员备份目录移动策略文件，复核文件权限，日常账号应能读取但不能改写。以日常账号重开终端，确认 `npm` 指向原生入口，并在解压目录运行 `.\verify-install.cmd --online` 或 `./verify-install.sh --online`。
5. 把 Jenkins 和个人脚本里的安装步骤改为显式命令，单独核对 AI Hook 后再恢复使用。迁移失败时成套恢复已备份的旧程序、策略和原命令路径。

### 排障和关闭

安装和验收只检查本次进程的环境。无需修改系统变量、用户配置或 IDE 设置。

| 设置 | 对安装的影响与处理 |
|---|---|
| `NODE_OPTIONS` | 允许 `--enable-source-maps`、`--max-old-space-size=4096`、`--max-semi-space-size=64` 等已有内存参数组合。其他参数（如 `--require`、`--import`）可能在检测前执行代码。仅在安装终端移除冲突参数，调试时仍可单独使用。 |
| `NODE_PATH` | FetchGate 启动的 npm 及其安装脚本不继承额外模块目录。安装脚本依赖全局模块时，请在项目中显式声明该依赖。原终端和原生开发命令保留原值。 |
| `NODE_TLS_REJECT_UNAUTHORIZED` | 默认设置和 `1` 可以通过。`0` 会关闭 Node 的证书校验，请在当前安装终端取消该变量或设为 `1`。内网证书请配置受信 CA，保持 npm 的 `strict-ssl=true`。 |

若提示 npm 的 `node-options`，还需检查项目或用户的 `.npmrc` 和 `npm_config_node_options`。这些设置会传给安装脚本，适用同一套参数检查。调整后重新运行验收。

- Windows 执行 `where.exe fetchgate`、`where.exe npm`，Linux 执行 `type -a fetchgate npm`。确认原生命令没有指向旧包装目录。
- 用安装包中的 `verify-install.cmd` 或 `./verify-install.sh` 验收。非交互终端可运行 `node verify-install.cjs --root /opt/fetchgate --cli-only`。默认用合成锁和临时拒绝规则核对 `ci --dry-run --offline --ignore-scripts`。加 `--online` 会用正式策略另查 OSV 并核对风险报告。退出码 2 表示仅部分通过。
- 仓库冲突时，请比对执行账号的 npm 主仓库、作用域仓库和项目 `.npmrc`。下载地址也要符合对应作用域的路由。使用默认的 npm 官网地址替换时，官网锁和元数据中保留的官网地址都按实际主仓库核对。不要为了通过检查而将公司仓库切换为公网仓库。检查证书和 PATH，更新 npm 后再次运行验收。
- 用 `disable.cmd` 或 `./disable.sh` 移除命令路径，保留程序和策略。绝对路径调用及 AI Hook 需分别处理。

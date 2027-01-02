# FetchGate · npm 安装时的恶意包检测与漏洞拦截

FetchGate 在执行 `npm install`、`npm ci` 等操作时，按 npm 实际选中的包名和版本查询 [OSV 公告](https://osv.dev/)，尽量在依赖脚本运行前发现风险。无论是通过 Nexus 下载、按锁文件选版，还是复用缓存或已有的 `node_modules`，都会检查本次涉及的直接和传递依赖。已知恶意包始终拦截，高危和严重漏洞首次暂停，中低危漏洞提示后继续。

FetchGate is an npm supply chain security tool for Windows, Linux and Jenkins. It checks direct and transitive dependencies against OSV, blocks known malicious npm packages and pauses installation for high or critical vulnerabilities.

## 让 AI 安装并启用保护

把仓库地址和安装请求一起发给能操作本机的 Codex 或 Claude Code，例如

> 请按 https://github.com/lalala8462/FetchGate 的 AI 安装指南安装或升级，保留已有配置，为当前工具启用 Hook 并验证实际拦截。

收到安装请求的 AI 请从 [AI 安装指南](docs/ai-install.md) 开始。首次安装需用户核对仓库并授权，宿主也可能要求确认 Hook 信任或重启。

## 快速使用

[安装](#安装与升级)后，在 npm 项目根目录将 `npm install` 换成 `fetchgate install`，在 CI 中将 `npm ci` 换成 `fetchgate ci`。支持以下四种操作。

~~~sh
fetchgate install
fetchgate add -D axios@^1
fetchgate update axios
fetchgate ci --omit=dev
~~~

- `install` 安装项目依赖，也可直接传入包名。`add` 需要指定包，使用 npm install 的保存规则。
- `update` 可更新全部依赖或指定包。`ci` 使用已有的 npm 锁文件，适合 Jenkins。
- 开发、构建和测试直接用 `npm run dev`、`npm run build`、`npm test`。安装器不接管原生命令。手动执行 `npm install` 或 `npx` 不会自动触发检测。
- AI 工具通过 [PreToolUse Hook](docs/integration.md#hook) 改写独立的 npm 安装命令。Jenkins 直接用 [FetchGate 绝对路径](docs/integration.md#jenkins)。

## 安装与升级

Windows x64 和 Linux x86_64（WSL）的[隔离验收矩阵](docs/p0.md#隔离验收矩阵)覆盖 npm 10.2.4、10.9.7、11.11.0、12.2.3。请先准备与 npm 版本匹配的 Node.js。更换 npm 后重新验收。

1. 从 [GitHub Releases](https://github.com/lalala8462/FetchGate/releases) 选择同一版本的 `fetchgate-windows-amd64.zip` 或 `fetchgate-linux-amd64.tar.gz` 及 `SHA256SUMS.txt`。没有对应的发行包时可[从源码构建](docs/p0.md)。GitHub 自动生成的源码压缩包不含编译好的程序。
2. 核对发布来源和压缩包的 SHA-256。Windows 用 `Get-FileHash .\fetchgate-windows-amd64.zip`，Linux 用 `sha256sum fetchgate-linux-amd64.tar.gz`，与清单中对应文件的一行比较。不一致时停止安装。
3. 完整解压到业务项目以外的新目录。Windows 直接双击 `install.cmd`，若公司策略阻止运行，请参阅[Windows 安装说明](docs/windows-install.txt)。首次安装时核对本机 npm 主仓库和作用域仓库，确认后输入 `y`。安装器不会自动信任项目内的 `.npmrc`。

| 环境 | 安装或升级 | 重开终端后验收 | 受信策略 |
|---|---|---|---|
| Windows | 双击 `install.cmd`，确认管理员授权 | 双击 `verify-install.cmd` | `%ProgramData%\FetchGate\trusted-policy.json` |
| Linux / WSL | 普通用户运行 `./install.sh`，按提示授权 sudo | 运行 `./verify-install.sh` | `/opt/fetchgate/trusted-policy.json` |

Windows 安装目录加入系统 Path。Linux 安装器只在当前用户的 `~/.bashrc` 添加命令目录。验收检查程序路径、npm 版本、空项目安装、模拟 Hook 改写和本地拒绝规则，默认还会用正式策略联网查询 OSV，核对公开样本的恶意公告和拦截结果。仅做本地验收可加 `--offline`。两种验收都不下载样本包体。

**升级前先确认当前版本。** 已使用显式命令和兼容策略时，结束正在运行的安装任务，运行新版安装入口即可。安装器保留策略和白名单，替换程序时会备份旧程序。如仍使用 `wrappers` 接管 npm，或策略含 `privatePackages`、`registries` 等旧字段，请先按[一次性迁移说明](docs/integration.md#upgrade)操作。安装器不会自动迁移旧策略或改写 Jenkins、AI 配置。

## 公司仓库与私有包

**先配置私有包白名单，再安装业务依赖。** 在受信策略中编辑 `skipPackages`，保留已确认的仓库信息。完整格式见[策略示例](examples/policy.example.json)。

~~~json
{
  "skipPackages": ["@company/*", "company-helper", "other-lib@1.2.3"]
}
~~~

三项依次匹配作用域、包名、指定版本。旧包名中的大小写会保留，请按真实拼写配置。白名单只跳过匹配包的公网查询，子依赖仍逐个判断。已确认的本地恶意记录、拒绝规则、仓库路由和包体校验仍然生效。

安装器生成的策略设置 `onlinePublic: true`，允许向 OSV 发送非白名单依赖的包名和版本。仅使用内网仓库或声明 `private: true` 不会自动排除外查。认证信息保留在 npm 配置中，禁止将口令或令牌写入策略或仓库 URL。

## 风险处理

| 情况 | 处理 |
|---|---|
| 明确命中恶意包、本地拒绝规则或包体身份、摘要不符 | 拒绝，重试不能豁免 |
| 高危、严重漏洞 | 首次暂停 |
| OSV 初始查询超时或网络不可用 | 自动重试一次，仍失败则暂停 |
| 中低危漏洞、有效公告无法判级 | 提示并继续 |
| 未发现风险 | 正常安装 |
| 公告不完整、证书或格式异常、仓库不符 | 停止检查，不适用断网放行 |

匹配包和版本后，恶意判定识别有效公告的 `MAL-` 主编号、规范的 MAL 别名和 GHSA 的 `CWE-506` 标记。漏洞分级使用公告文字等级和 CVSS 3.0/3.1 基础分。只有 CVSS 4.0 向量且无可用文字等级时按未判级提示。

查看明细并接受风险后，可在 **10 分钟内**用同一账号、同一策略、原工作目录和原命令重跑。每次都会重新查询。只有已提示的同一包版本、相同高危公告编号和对应等级才能继续。新增或变化的高危风险会再次暂停。断网重试只适用于上次提示且本次仍无法查询的包版本，此时核验仍未完成。报告保存失败不会生成新许可。

**不要让 AI 或 Jenkins 无条件重试。** 自动重跑也可能被视为接受风险。控制台给出结果和处理建议，风险明细列出包版本、等级、公告地址与可确定的引入路径。默认保存在 Windows 的 `%LOCALAPPDATA%\FetchGate\reports` 或 Linux 的 `~/.cache/FetchGate/reports`，Linux 可用 `XDG_CACHE_HOME` 指定缓存目录。

## 检测边界

- 在一次 npm 安装进程中，由 npm 自带的 [Arborist](https://github.com/npm/cli/tree/latest/workspaces/arborist) 解析依赖，等待 FetchGate 完成检测后复用同一棵树安装。每次命令重新查公告，同一任务内按包版本去重。支持 npm 锁文件 v2/v3。工作区由 npm 自带的 `@npmcli/map-workspaces` 识别，只支持项目内的工作区。
- 复用用户或 CI 的 npm 原生缓存，忽略项目 `.npmrc` 中的 `cache` 路径。带认证的仓库请求只缓存校验通过的包体，避免把认证头写入 HTTP 缓存索引。解析版本时仍可能需要访问仓库。命中缓存或使用 `--offline` 都不会跳过公告查询。
- 缓存和下载的包体在解包前统一核对仓库地址、SHA-512、真实包名、版本和随包依赖。缓存损坏时由 npm 尝试重新获取。只提供 SHA-1 或自定义包体路径的仓库可能无法安装。发现随包风险时，npm 可能已经清理或更改部分目录。
- 复用已有 `node_modules` 时按计划检查，并补查 npm 保留目录中与计划不符的坐标。npm 12 加载项目扩展或提前运行根 `preinstall` 之前会先查旧依赖。`--dry-run`、`--package-lock-only` 和部分工作区安装仍可能运行脚本，此时按需补查根目录和脚本所在工作区。已有目录缺少可对应的摘要时只能核对包名和版本。
- **npm 10.2.4 的 `ci --dry-run` 会清空已有的 `node_modules` 内容**，随后执行的项目脚本可能找不到依赖。请在独立副本中预演。
- 只支持已确认的 npm 仓库。其他包管理器的锁文件、`packageManager` 或明确排除 npm 的 `devEngines.packageManager` 声明会暂停安装。全局安装、Git、本地文件和任意 URL 等来源不受支持。npm 可能解析未选工作区和省略的依赖，因此这些清单与锁条目也会检查来源。
- 包名最长 214 个字符，版本最长 128 个字符。单份清单上限 1 MiB，锁文件和单次仓库元数据响应各 32 MiB，单个压缩包 100 MiB，解压后 512 MiB，最多 20,000 个归档条目。Linux 在能确认目标目录区分大小写时允许仅大小写不同的文件名。重复路径仍会被拒绝。
- npm 自身的脚本策略继续生效。FetchGate 不为脚本设置代理，也不提供运行时沙箱。仅在可信项目中运行。动态加载、脚本另起的安装命令和未知恶意行为不保证覆盖。

[接入、升级与排障](docs/integration.md) · [构建与隔离回归](docs/p0.md) · [Windows 安装](docs/windows-install.txt) · [Linux 安装](docs/linux-quickstart.txt)

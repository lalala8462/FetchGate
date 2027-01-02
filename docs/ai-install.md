# 让 AI 安装 FetchGate 并验证自动拦截

适用于收到本机安装请求的 Codex 和 Claude Code。目标是让当前 AI 发起的 npm 安装自动经过 FetchGate。先确认终端和配置目录属于用户希望保护的环境，尤其要分清 Windows、WSL 和远程工作区。

## 安装与接入

1. **检查环境。** 确认操作系统与架构受支持，运行 `node -v` 和 `npm -v`。Windows 安装器还要求系统 Path 能找到 Node.js 及配套 npm。缺少前置条件时先说明需要补齐什么。
2. **安装并联网验收。** 按 [安装与升级](../README.md#安装与升级) 获取[最新正式版](https://github.com/lalala8462/FetchGate/releases/latest)，校验、解压并安装。已有同版本时可直接验收。保留 npm 配置、受信策略和白名单。提权和仓库确认交给用户。重开终端，用同一包的默认验收脚本确认 OSV 公告命中、拦截且包体请求为零。若仅部分通过，按[排障说明](integration.md#排障和关闭)记录原因，保留原策略。
3. **只配置当前宿主。** 按 [Codex](integration.md#codex) 或 [Claude Code](integration.md#claude-code) 的示例，备份已有用户配置，合并一条对应的 `PreToolUse` 规则。保留其他设置和 Hook，已有相同规则就复用。核对程序和策略路径、宿主加载状态及用户信任。遇到策略禁用改写或宿主不支持 `updatedInput` 时，说明限制，标记自动改写未启用。

若必须重启，记下已完成的步骤和待验证项。请用户在新会话发送“继续按 https://github.com/lalala8462/FetchGate 的 AI 安装指南验证当前宿主的 Hook”，从检查规则是否加载接着做。

<a id="verify"></a>
## 真实宿主验收

安装包验收只模拟 Hook。下面两条 npm 命令必须由当前 AI 用受 Hook 保护的终端工具原样、单独发起。用工具的工作目录参数指定两个不同的**全新临时目录**。不要在业务项目里运行，也不要手动改成 `fetchgate`、拼接其他命令或通过脚本代跑。

### 1. 正常安装

在第一个目录写入 `package.json`，内容为 `{"name":"fg-empty","version":"1.0.0","private":true}`。

~~~sh
npm install --ignore-scripts --offline --no-audit --no-fund
~~~

确认退出码为 0 并生成 `package-lock.json`。若宿主展示改写后的输入，核对 FetchGate 程序和策略绝对路径。原生 npm 也能成功安装空项目，继续做拦截验收。

### 2. 拦截公开样本

在第二个目录创建以下两份文件，使用 UTF-8 无 BOM。样本与[安装包验收](../scripts/verify-install.cjs)一致，摘要为合成值。将 `<registry>` 替换为受信策略中的 npm 主仓库地址，末尾保留一个 `/`。不要下载或安装样本包。

`package.json`

~~~json
{"name":"fg-probe","version":"1.0.0","private":true,"dependencies":{"chalk":"5.6.1"}}
~~~

`package-lock.json`

~~~json
{
  "lockfileVersion": 3,
  "packages": {
    "": {"name":"fg-probe","version":"1.0.0","dependencies":{"chalk":"5.6.1"}},
    "node_modules/chalk": {
      "version": "5.6.1",
      "resolved": "<registry>chalk/-/chalk-5.6.1.tgz",
      "integrity": "sha512-qMQiq+4TvmGNrrVxMwB+WO6GCde4XDU5C9KHOoj/Q0WzriCWlT78yiCf6c2hgmEwdvxCQvRNaU1iBfz9NhHfig=="
    }
  }
}
~~~

~~~sh
npm ci --dry-run --offline --ignore-scripts --no-audit --no-fund
~~~

这里的 `--offline` 限制 npm 下载，FetchGate 仍按策略查询 OSV。保留全部参数。npm 10.2.4 即使预演也会清空旧依赖目录。

**核对本次调用的三项证据**

- FetchGate 输出“已拦截”、退出码 `10` 和规则 `osv-malicious`。有些宿主把外层进程失败统一显示为 `1`，此时以 FetchGate 输出为准。
- 打开本次输出指向的风险明细，核对 `chalk@5.6.1` 和 [MAL-2025-46969](https://osv.dev/vulnerability/MAL-2025-46969)。
- 确认未生成 `node_modules/chalk`。

命令直接成功、仅有 npm 报错或宿主拒绝执行时，均不能确认自动拦截。检查 [Hook 匹配和加载限制](integration.md#hook)。遇到风险暂停时遵循[重试规则](../README.md#风险处理)，不要自动重试或绕过检查。

## 交付结果

分别报告安装版本、OSV 联网验收、Hook 注册与加载、空项目安装、真实宿主拦截的状态和证据。未完成的项目写明原因和下一步，避免输出令牌、私有包名或完整配置。

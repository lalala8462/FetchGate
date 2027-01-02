package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"fetchgate/internal/guard"
)

func main() { os.Exit(run()) }
func fail(err any) int {
	fmt.Fprintln(os.Stderr, "[FetchGate]", err)
	return guard.Fault
}

func run() int {
	exe, err := os.Executable()
	if err != nil {
		return fail("无法确定程序路径。")
	}
	f := flag.NewFlagSet("fetchgate", flag.ContinueOnError)
	policy := f.String("policy", filepath.Join(filepath.Dir(exe), "trusted-policy.json"), "受信策略文件的路径")
	timeout := f.Duration("timeout", 0, "可选的命令超时，例如 30m")
	events := f.Bool("events", false, "向标准错误写入任务事件")
	f.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法  fetchgate [选项] install | add <包名...> | update [包名...] | ci  [npm 选项]")
		f.PrintDefaults()
	}
	switch f.Parse(os.Args[1:]) {
	case nil:
	case flag.ErrHelp:
		return guard.Allow
	default:
		return guard.Fault
	}
	if f.NArg() == 0 || *policy == "" || *timeout < 0 {
		f.Usage()
		return guard.Fault
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	a := f.Args()
	cwd, err := os.Getwd()
	if err != nil {
		return fail("无法确定工作目录。")
	}
	switch a[0] {
	case "setup-registries", "setup-policy":
		if len(a) != 1 {
			return guard.Review
		}
		if a[0] == "setup-policy" {
			err = guard.SetupPolicy(os.Stdin, os.Stdout, os.Stderr)
		} else {
			inspect, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			err = guard.DetectRegistries(inspect, cwd, os.Stdout)
		}
		if err != nil {
			return fail(err)
		}
		return guard.Allow
	case "hook", "setup-npm-version", "install", "add", "ci", "update":
	default:
		f.Usage()
		return guard.Review
	}
	path, err := filepath.Abs(*policy)
	var p *guard.Policy
	if err == nil && guard.OutsideProject(cwd, path) && guard.OutsideProject(cwd, exe) {
		p, _ = guard.ReadPolicy(path)
	}
	if a[0] == "hook" {
		claude := len(a) == 2 && a[1] == "--claude"
		if !claude && len(a) != 1 {
			return guard.Review
		}
		if guard.Hook(p, path, exe, os.Stdin, os.Stdout, claude) != nil {
			return guard.Fault
		}
		return guard.Allow
	}
	if p == nil {
		return fail("配置异常，已停止（退出码 12）。请检查策略格式、权限和项目外的安装路径。")
	}
	if a[0] == "setup-npm-version" {
		version, err := guard.InstalledNpmVersion(ctx, cwd)
		if err != nil || len(a) != 1 {
			return fail("无法核对 npm 版本。")
		}
		fmt.Println(version)
		return guard.Allow
	}

	start := time.Now().UTC()
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fail("无法分配任务编号。")
	}
	task, stamp := fmt.Sprintf("%x", id), start.Format(time.RFC3339Nano)
	emit := json.NewEncoder(os.Stderr).Encode
	if *events {
		emit(map[string]any{"event": "task_start", "taskId": task, "timestamp": stamp})
	}
	r := guard.Run(ctx, p, cwd, a, os.Stdout, os.Stderr)
	r.TaskID, r.StartedAt, r.Operation, r.ElapsedMS = task, stamp, a[0], time.Since(start).Milliseconds()
	if writeRiskSummary(os.Stderr, cwd, r) {
		r.FinishRetry(os.Stderr)
	}
	if *events {
		emit(taskEnd(r))
	}
	if notice := stopNotice(r); notice != "" {
		fmt.Fprintln(os.Stderr, notice)
	}
	return r.ExitCode
}

func taskEnd(r guard.Report) map[string]any {
	return map[string]any{
		"event": "task_end", "taskId": r.TaskID, "manager": "npm", "operation": r.Operation,
		"decision": r.Decision(), "exitCode": r.ExitCode, "elapsedMs": r.ElapsedMS,
		"metrics": r.Metrics, "rules": eventRules(r.Findings),
	}
}

// 只展示决定退出码的规则，避免回显私有坐标和命令参数。
var advice = map[string]string{
	"operator-deny-coordinate":                        "命中本地策略拒绝规则，请检查直接和传递依赖。",
	"operator-deny-digest":                            "命中本地策略拒绝规则，请核对下载摘要。",
	"osv-query-timeout":                               "OSV 查询超时，自动重试一次仍未收到结果。",
	"osv-network-unavailable":                         "无法访问 OSV 查询服务，请核对网络和服务状态。",
	"osv-active-advisory":                             "命中 OSV 漏洞公告，请核对受影响的版本和公告编号。",
	"osv-malicious":                                   "命中 OSV 恶意软件公告，请检查直接和传递依赖。",
	"osv-previously-malicious":                        "该版本曾命中恶意包公告。请重新查询 OSV 或更换依赖版本。",
	"digest-mismatch":                                 "包体摘要冲突，请核查镜像来源。",
	"archive-identity-mismatch":                       "包体身份冲突，请核查镜像来源。",
	"osv-evidence-incomplete":                         "公网核验依据不足，请检查情报服务和私有包配置。",
	"lock-missing":                                    "缺少锁文件，请核对项目目录与检出内容。",
	"unsupported-or-conflicting-package-manager-lock": "仅支持 npm 项目，请核对 packageManager、devEngines.packageManager 和锁文件。",
	"unknown-coordinate":                              "无法确认包名或版本，请检查依赖清单、锁文件与已安装目录是否一致。",
	"manifest-source-unsupported":                     "请检查 package.json 及依赖清单中的来源。仅支持 npm 仓库，省略安装的依赖也可能参与解析。",
	"workspace-source-unsupported":                    "工作区 package.json 中有不支持的依赖来源，请检查所有工作区的 Git、本地路径或 URL 依赖。",
	"lock-source-unsupported":                         "请检查 npm 锁文件中不受支持的依赖来源或 resolved 地址。",
	"workspace-directory-unverified":                  "无法确认工作区目录，请检查 workspaces 路径是否位于项目内。",
	"unbound-lock-url-or-digest":                      "安装计划中的地址或摘要无法与受信仓库和作用域对应，请检查锁文件与仓库配置。",
	"invalid-npm-plan":                                "无法确认实际安装计划，请检查 npm 版本。",
	"npm-plan-not-confirmed":                          "未收到完整安装计划，请执行安装验收。",
	"unsupported-command-or-override":                 "命令或参数不受支持。开发、构建和测试请直接用原生 npm。",
	"node-environment-override":                       "NODE_OPTIONS 含未允许的启动参数，可能在检测前加载代码。请仅在当前安装终端移除该参数，或将它移到开发、调试命令中。",
	"node-tls-verification-disabled":                  "NODE_TLS_REJECT_UNAUTHORIZED=0 会关闭 TLS 证书校验。请在当前安装终端取消该变量或设为 1，内网证书请配置信任的 CA。",
	"npm-node-options-override":                       "npm 的 node-options 可能让安装脚本额外加载代码。请检查 .npmrc 和 npm_config_node_options，将未允许的参数移到开发命令中。",
	"effective-config-conflict":                       "请核对本机 npm 仓库和代理配置。",
	"public-query-not-enabled":                        "策略未授权公网查询。请先确认私有包白名单和 onlinePublic 设置。",
}

func stopNotice(r guard.Report) string {
	if r.ExitCode == guard.Allow {
		return ""
	}
	status := map[int]string{guard.Deny: "已拦截", guard.Review: "已停止，待复核", guard.Fault: "检测异常，已停止", guard.ChildFailure: "子命令执行失败"}[r.ExitCode]
	detail, tip := fmt.Sprintf("退出码 %d", r.ExitCode), "请检查 npm 输出、配置和访问权限。"
	for _, f := range r.Findings {
		if f.ExitCode == r.ExitCode {
			detail += "，规则 " + f.Rule
			tip = cmp.Or(advice[f.Rule], tip)
			break
		}
	}
	return "[FetchGate] " + status + "（" + detail + "）。" + tip
}

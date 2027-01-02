package guard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// 人工、流水线和 Hook 共用一条安装链路。重试按用户输入的原始命令区分。
func Run(ctx context.Context, p *Policy, cwd string, args []string, stdout, stderr io.Writer) Report {
	local := *p
	local.retry = newRetryWindow(cwd, args, p.rawSHA256, time.Now)
	return runWithGate(ctx, &local, cwd, args, stdout, stderr, NewGate)
}

// 只在明细已交付后记录暂停原因。重跑不延长原有窗口。
func (r Report) FinishRetry(out io.Writer) {
	for _, f := range r.Findings {
		if f.Rule == "malware-marker-write-failed" || f.Rule == "osv-malicious" && r.retry == nil {
			fmt.Fprintln(out, "[FetchGate] 已拦截恶意包，但无法保存拒绝记录。请检查用户缓存权限，避免在 OSV 不可用时重跑。")
			return
		}
		if r.ExitCode == Review && f.Failed() && continuedRules[f.Rule] == "" {
			return
		}
	}
	if r.ExitCode != Review {
		return
	}
	if r.retry.reconcile(r.Findings, true) != nil {
		fmt.Fprintln(out, "[FetchGate] 无法保存提示记录，重跑时仍可能暂停。")
		return
	}
	fmt.Fprintln(out, "[FetchGate] 请核对风险明细。确认后，10 分钟内在原目录重跑相同命令，可继续已提示且未变化的高危、严重或查询不可用风险。恶意包不能放行。")
}

//go:embed *.cjs
var npmPlan embed.FS

func runWithGate(ctx context.Context, p *Policy, cwd string, args []string, stdout, stderr io.Writer, makeGate func(*Policy) *Gate) Report {
	cmdArgs := installArgs(args)
	if cmdArgs == nil {
		return failed("unsupported-command-or-override", Review)
	}
	if !safeNodeOptions(os.Getenv("NODE_OPTIONS")) {
		return failed("node-environment-override", Review)
	}
	if os.Getenv("NODE_TLS_REJECT_UNAUTHORIZED") == "0" {
		return failed("node-tls-verification-disabled", Review)
	}
	// 只隔离本次 npm 进程的额外模块搜索目录，保留调用方环境。
	env := slices.DeleteFunc(os.Environ(), func(item string) bool {
		key, _, _ := strings.Cut(item, "=")
		return strings.EqualFold(key, "NODE_PATH")
	})
	node, npm, e := selectedNpmCLI(ctx, cwd, env, false)
	if e != nil {
		return failed("installed-npm-not-resolved", Fault)
	}
	if !p.validRegistryCA(cwd) {
		return failed("registry-ca-invalid", Review)
	}
	dir, e := os.MkdirTemp("", "fetchgate-task-")
	if e != nil {
		return failed("task-directory-failed", Fault)
	}
	defer os.RemoveAll(dir)
	var token [24]byte
	if _, err := rand.Read(token[:]); err != nil || os.CopyFS(dir, npmPlan) != nil {
		return failed("task-protocol-setup-failed", Fault)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return failed("task-listen-failed", Fault)
	}
	g := makeGate(p)
	defer g.Close()
	g.token = fmt.Sprintf("%x", token)
	settings, _ := json.Marshal(map[string]any{
		"port": listener.Addr().(*net.TCPAddr).Port, "token": g.token,
		"command": cmdArgs[0], "add": args[0] == "add",
	})
	srv := http.Server{Handler: http.HandlerFunc(g.handleTask), ReadHeaderTimeout: 8 * time.Second, MaxHeaderBytes: 64 << 10}
	go srv.Serve(listener)
	defer srv.Close()

	cmd := exec.CommandContext(ctx, node, append([]string{"--require", filepath.Join(dir, "npm-plan.cjs"), npm}, cmdArgs...)...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = cwd, env, os.Stdin, stdout, stderr
	cmd.Env = append(cmd.Env, "FETCHGATE_TASK="+string(settings),
		"npm_config_logs_max=0", "npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_allow_git=none")
	err = runManaged(cmd)
	shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	stopped := srv.Shutdown(shutdown)
	g.mu.Lock()
	defer g.mu.Unlock()
	if stopped != nil {
		g.record(finding(Fault, "task-incomplete", ""))
	}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return g.report(exit.ExitCode())
	case err != nil || ctx.Err() != nil:
		g.record(finding(Fault, "managed-child-failed", ""))
	case !g.completed && ExitCode(g.findings, 0) == Allow:
		g.record(finding(Fault, "npm-plan-not-confirmed", ""))
	}
	return g.report(0)
}

// 子进程仅借用宿主访问固定的 OSV 地址和用户缓存。仓库凭据始终留在 npm 中。
func (g *Gate) handleTask(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/plan" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-FetchGate")), []byte(g.token)) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var msg struct {
		Phase, ID, Rule string
		Code            int
		Metrics         Metrics
		Config          map[string]any
		Queries         []osvQuery
		Results         []Finding
		Skipped         []string
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&msg) != nil {
		msg.Phase = ""
	}
	if msg.Phase == "osv" {
		g.intel.respond(w, r.Context(), msg.ID, msg.Queries)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.metrics = msg.Metrics
	switch msg.Phase {
	case "config":
		if !safeNodeOptions(msg.Config["node-options"]) {
			g.record(finding(Review, "npm-node-options-override", ""))
			break
		}
		if checkConfig(g.Policy, msg.Config) {
			json.NewEncoder(w).Encode(g.Policy)
			return
		}
		g.record(finding(Review, "effective-config-conflict", ""))
	case "results":
		g.decide(msg.Results, msg.Skipped)
	case "ready":
		g.completed = true
	case "stop":
		if msg.Code != Deny && msg.Code != Fault {
			msg.Code = Review
		}
		g.metrics.BlockedRequests++
		g.record(finding(msg.Code, msg.Rule, ""))
	default:
		g.record(finding(Fault, "invalid-npm-plan", ""))
	}
	if ExitCode(g.findings, 0) != Allow {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

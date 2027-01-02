package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type installedLock struct {
	Packages map[string]struct {
		Version   string
		Integrity string
		DevOnly   bool `json:"dev"`
		InBundle  bool
	}
}

// 运行真实 npm，仓库只监听环回地址。每轮重新模拟公告，不能从上一轮的成功结果
// 推断当前安全，也不能把上一轮的恶意判定当作已完成本轮查询。
func TestActualNpmInstall(t *testing.T) {
	isolatedNpmEnv(t)
	for _, scenario := range []string{
		"bundle", "bundle-optional", "warm", "normal-transitive", "bundle-new-malware",
		"history", "overrides", "optional", "replace-dev", "omit-dev", "legacy-peer", "warm-target", "multi-target",
		"transitive-warm", "version-only-ci", "omit-optional", "optional-503", "workspace-params",
	} {
		t.Run(scenario, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			retryTestCache(t, t.TempDir())
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			registry := srv.URL + "/repo/"
			t.Setenv("npm_config_registry", registry)
			p, err := ParsePolicy([]byte(fmt.Sprintf(`{"version":"fixture","registry":%q,"onlinePublic":true}`, registry)))
			if err != nil {
				t.Fatal(err)
			}
			args := npmProject(t, cwd, scenario, registry, mux)
			for pass := 1; pass <= 2; pass++ {
				marker := filepath.Join(cwd, fmt.Sprintf("installed-%d.marker", pass))
				t.Setenv("FETCHGATE_NPM_MARKER", marker)
				var malicious Package
				block := false
				switch scenario {
				case "warm", "warm-target":
					malicious, block = Package{"sample-main", "1.0.0"}, true
				case "bundle", "bundle-optional", "normal-transitive", "bundle-new-malware", "transitive-warm":
					if scenario != "bundle-new-malware" || pass == 2 {
						malicious, block = Package{"sample-inner", "1.0.0"}, true
					}
				case "history", "replace-dev", "omit-dev", "omit-optional":
					malicious = Package{"sample-main", "0.1.0"}
				case "overrides":
					malicious = Package{"sample-inner", "0.1.0"}
				}
				if scenario == "version-only-ci" && pass == 2 {
					args = []string{"ci", "--silent"}
				}
				r, queries := runNpmFixture(t, p, cwd, args, malicious)
				mark, markErr := os.ReadFile(marker)
				if block {
					matched := slices.ContainsFunc(r.Findings, func(f Finding) bool {
						return f.Rule == "osv-malicious" && f.Component == "npm:"+malicious.Key()
					})
					if r.ExitCode != Deny || !matched || !queries[malicious] || !os.IsNotExist(markErr) {
						t.Fatalf("第 %d 轮未在脚本执行前拦截 %s，标记 %q，外查 %v，结果 %+v", pass, malicious.Key(), mark, queries, r)
					}
					continue
				}
				if r.ExitCode != Allow || r.ChildExitCode != 0 || queries[malicious] {
					t.Fatalf("第 %d 轮未按实际安装范围放行，外查 %v，结果 %+v", pass, queries, r)
				}
				main := Package{"sample-main", "1.0.0"}
				inner := Package{"sample-inner", "1.0.0"}
				want := main
				if scenario == "omit-dev" || scenario == "omit-optional" {
					want = inner
					if _, err := os.Stat(filepath.Join(cwd, "node_modules", main.Name)); !os.IsNotExist(err) {
						t.Fatal("npm ci 安装了要求省略的依赖", err)
					}
				}
				if !queries[want] || (scenario == "overrides" || scenario == "bundle-new-malware" || scenario == "multi-target") && !queries[inner] {
					t.Fatalf("第 %d 轮没有复查实际依赖，外查 %v", pass, queries)
				}
				if scenario != "replace-dev" && scenario != "multi-target" && scenario != "workspace-params" && (markErr != nil || len(mark) == 0) {
					t.Fatal("安全安装应保留生命周期脚本", markErr)
				}
				data, err := os.ReadFile(filepath.Join(cwd, "package-lock.json"))
				var lock installedLock
				if err != nil || json.Unmarshal(data, &lock) != nil || lock.Packages["node_modules/"+want.Name].Version != want.Version {
					t.Fatal("npm 未写入预期版本", err)
				}
				if scenario == "bundle-new-malware" && !lock.Packages["node_modules/sample-main/node_modules/sample-inner"].InBundle {
					t.Fatal("首轮必须产生真实 inBundle 锁项")
				}
				if scenario == "replace-dev" && !lock.Packages["node_modules/sample-main"].DevOnly {
					t.Fatal("更新后未保留开发依赖")
				}
				if scenario == "version-only-ci" && pass == 2 && r.Metrics.VerifiedDeliveries == 0 {
					t.Fatal("只有版本的锁用于 ci 时仍需核实实际下载")
				}
			}
		})
	}
}

func npmProject(t *testing.T, cwd, scenario, registry string, mux *http.ServeMux) []string {
	t.Helper()
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// 项目 postinstall 实际加载依赖。被拦截版本自身的安装脚本也会写同一个标记。
	const marker = `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER, "executed")`
	root := map[string]any{"name": "demo", "version": "1.0.0", "dependencies": map[string]string{"sample-main": "1.0.0"},
		"scripts": map[string]string{"postinstall": "node verify.cjs"}}
	parent := map[string]any{"name": "sample-main", "version": "1.0.0"}
	child := map[string]any{"name": "sample-inner", "version": "1.0.0", "scripts": map[string]string{"postinstall": "node mark.cjs"}}
	files := map[string]string{"package/index.js": `module.exports="parent"`}
	args := []string{"install"}
	load := "sample-main"
	switch scenario {
	case "bundle", "bundle-optional", "bundle-new-malware", "normal-transitive", "transitive-warm", "overrides":
		ver := "1.0.0"
		if scenario == "transitive-warm" {
			writeWorkspaceFixture(t, cwd, "node_modules/sample-inner/package.json", encode(child))
			writeWorkspaceFixture(t, cwd, "node_modules/sample-inner/index.js", marker)
		}
		if scenario == "overrides" {
			ver = "0.1.0"
			root["overrides"] = map[string]string{"sample-inner": "1.0.0"}
		}
		parent["dependencies"] = map[string]string{"sample-inner": ver}
		files["package/index.js"] = `module.exports=require("sample-inner")`
		if strings.HasPrefix(scenario, "bundle") {
			if scenario == "bundle-optional" {
				root["optionalDependencies"] = root["dependencies"]
				delete(root, "dependencies")
				root["scripts"] = map[string]string{"postinstall": "node mark-root.cjs"}
				writeWorkspaceFixture(t, cwd, "mark-root.cjs", marker)
			}
			parent["bundleDependencies"] = []string{"sample-inner"}
			base := "package/node_modules/sample-inner/"
			files[base+"package.json"] = encode(child)
			files[base+"index.js"] = `module.exports="inner"`
			files[base+"mark.cjs"] = marker
		}
	case "warm", "warm-target", "version-only-ci":
		if scenario == "warm-target" {
			delete(root, "dependencies")
			args = []string{"install", "sample-main@1.0.0"}
		}
		writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", encode(parent))
		writeWorkspaceFixture(t, cwd, "node_modules/sample-main/index.js", `module.exports="reused"`)
	case "legacy-peer":
		parent["peerDependencies"] = map[string]string{"peer-missing": "^1"}
		args = []string{"install", "--legacy-peer-deps"}
	case "multi-target":
		delete(root, "dependencies")
		args = []string{"add", "-D", "sample-main@^1.0.0", "sample-inner@latest", "--no-fund", "--legacy-peer-deps"}
	case "workspace-params":
		delete(root, "dependencies")
		root["workspaces"] = []string{"packages/*"}
		writeWorkspaceFixture(t, cwd, "packages/client/package.json", `{"name":"client","version":"1.0.0","dependencies":{"sample-main":"1.0.0"}}`)
		args = []string{"install", "--workspace", "packages/client", "--loglevel", "warn", "--save-prefix", "~", "--omit", "dev"}
	case "optional-503":
		args = append(args, "--fetch-retry-mintimeout=5", "--fetch-retry-maxtimeout=10")
		root["optionalDependencies"] = map[string]string{"opt-sample": "1.0.0"}
		mux.HandleFunc("/repo/opt-sample", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	case "optional":
		// 模拟缺失的可选包，仓库直接返回 404。
		root["optionalDependencies"] = map[string]string{"opt-sample": "1.0.0"}
	case "replace-dev", "omit-dev", "omit-optional":
		delete(root, "dependencies")
		root["devDependencies"] = map[string]string{"sample-main": "0.1.0"}
		args = []string{"install", "-D", "sample-main@1.0.0"}
		if scenario == "omit-dev" || scenario == "omit-optional" {
			args = []string{"ci", "--omit=dev"}
			if scenario == "omit-optional" {
				root["optionalDependencies"] = root["devDependencies"]
				delete(root, "devDependencies")
				args = []string{"ci", "--omit=optional"}
			}
			load = "sample-inner"
			root["dependencies"] = map[string]string{load: "1.0.0"}
		}
	}
	writeWorkspaceFixture(t, cwd, "package.json", encode(root))
	writeWorkspaceFixture(t, cwd, "verify.cjs", fmt.Sprintf(`require(%q); %s`, load, marker))
	lock := map[string]any{"": root}
	// 只有历史元数据包含 Git 来源，当前选择的版本始终来自本机仓库。
	for _, pkg := range []map[string]any{parent, child} {
		name := pkg["name"].(string)
		versions := map[string]any{}
		for _, version := range []string{"1.0.0", "0.1.0"} {
			entry := pkg
			contents := map[string]string{"package/index.js": `module.exports="inner"`, "package/mark.cjs": marker}
			if version == "0.1.0" {
				entry = map[string]any{"name": name, "version": version}
				if scenario == "history" && name == "sample-main" {
					entry["dependencies"] = map[string]string{"old": "git+https://example.invalid/old.git"}
				}
			} else if name == "sample-main" {
				contents = files
			}
			contents["package/package.json"] = encode(entry)
			body := tarBytes(t, contents)
			path := name + "/-/" + name + "-" + version + ".tgz"
			entry["dist"] = map[string]string{"tarball": registry + path, "integrity": digest(body)}
			versions[version] = entry
			mux.HandleFunc("/repo/"+path, func(w http.ResponseWriter, r *http.Request) {
				if version == "0.1.0" || name == "sample-inner" && (scenario == "normal-transitive" || strings.HasPrefix(scenario, "bundle")) {
					t.Errorf("不应下载 %s", path)
				}
				w.Write(body)
			})
			if scenario == "script-lock" {
				if name == "sample-main" && version == "1.0.0" {
					lock["node_modules/"+name] = map[string]any{"version": version, "resolved": registry + path, "integrity": digest(body)}
				}
			} else if (name == "sample-main" && version == "0.1.0") || ((scenario == "omit-dev" || scenario == "omit-optional") && name == "sample-inner" && version == "1.0.0") {
				lock["node_modules/"+name] = map[string]any{"version": version, "dev": name == "sample-main" && scenario != "omit-optional", "optional": name == "sample-main" && scenario == "omit-optional", "resolved": registry + path, "integrity": digest(body)}
			}
		}
		meta := encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": versions})
		mux.HandleFunc("/repo/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, meta)
		})
	}
	if scenario == "replace-dev" || scenario == "omit-dev" || scenario == "omit-optional" || scenario == "script-lock" {
		writeWorkspaceFixture(t, cwd, "package-lock.json", encode(map[string]any{"lockfileVersion": 3, "packages": lock}))
	}
	return args
}

func nativeCI(t *testing.T, cwd string, flags ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, cli, err := selectedNpmCLI(ctx, cwd, os.Environ(), false)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{cli, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier"}
	cmd := exec.CommandContext(ctx, node, append(args, flags...)...)
	cmd.Dir = cwd
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("原生 ci 失败 %v %s", err, out)
	}
}

func runNpmFixture(t *testing.T, p *Policy, cwd string, args []string, malicious Package) (Report, map[Package]bool) {
	t.Helper()
	queries := map[Package]bool{}
	var mu sync.Mutex
	factory := func(p *Policy) *Gate {
		g := NewGate(p)
		g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
			if r.URL.Host == "api.osv.dev" && r.Method == "POST" && r.URL.Path == "/v1/querybatch" {
				var batch struct{ Queries []osvQuery }
				if json.NewDecoder(r.Body).Decode(&batch) != nil {
					return 400, "{}"
				}
				results := make([]string, len(batch.Queries))
				mu.Lock()
				defer mu.Unlock()
				for i, q := range batch.Queries {
					k := Package{q.Package.Name, q.Version}
					queries[k] = true
					results[i] = "{}"
					if k == malicious {
						results[i] = `{"vulns":[{"id":"MAL-SYNTHETIC","modified":"2024-01-01T00:00:00Z"}]}`
					}
				}
				return 200, `{"results":[` + strings.Join(results, ",") + "]}"
			}
			if r.URL.Host == "api.osv.dev" && r.Method == "GET" && r.URL.Path == "/v1/vulns/MAL-SYNTHETIC" {
				return 200, fmt.Sprintf(`{"id":"MAL-SYNTHETIC","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"name":%q,"ecosystem":"npm"},"versions":[%q]}]}`, malicious.Name, malicious.Version)
			}
			t.Error("意外的公告请求")
			return 400, "{}"
		})
		return g
	}
	p.retry = newRetryWindow(cwd, args, p.rawSHA256, time.Now)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	r := runWithGate(ctx, p, cwd, args, io.Discard, io.Discard, factory)
	r.FinishRetry(io.Discard)
	return r, queries
}

func scriptProject(t *testing.T) (string, *Policy, string) {
	t.Helper()
	cwd := isolatedNpmProject(t)
	retryTestCache(t, t.TempDir())
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	registry := srv.URL + "/repo/"
	t.Setenv("npm_config_registry", registry)
	marker := filepath.Join(cwd, "loaded.txt")
	t.Setenv("FETCHGATE_NPM_MARKER", marker)
	p := fixturePolicy(t, registry)
	p.OnlinePublic = true
	npmProject(t, cwd, "script-lock", registry, mux)
	return cwd, p, marker
}

// 锁指向新版，部分命令仍让生命周期脚本读取旧目录。
func TestNpmScriptDiskVersion(t *testing.T) {
	isolatedNpmEnv(t)
	for _, tc := range []struct {
		cmd, event string
		want       int
		marker     string
	}{
		{"install --dry-run", "postinstall", Deny, ""},
		{"install --package-lock-only", "postinstall", Deny, ""},
		{"ci --dry-run", "postinstall", Deny, ""},
		{"ci --dry-run", "preinstall", Deny, ""},
		{"install --dry-run --ignore-scripts", "postinstall", Allow, ""},
		{"install --dry-run", "", Allow, ""},
		{"install", "postinstall", Allow, "parent"},
		{"ci", "postinstall", Allow, "parent"},
	} {
		t.Run(tc.cmd+"/"+tc.event, func(t *testing.T) {
			cwd, p, marker := scriptProject(t)
			writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"name":"sample-main","version":"0.1.0"}`)
			writeWorkspaceFixture(t, cwd, "node_modules/sample-main/index.js", `module.exports="old"`)
			scripts := ""
			if tc.event != "" {
				scripts = fmt.Sprintf(`,"scripts":{%q:"node verify.cjs"}`, tc.event)
			}
			writeWorkspaceFixture(t, cwd, "package.json", `{"name":"demo","version":"1.0.0","dependencies":{"sample-main":"1.0.0"}`+scripts+"}")
			writeWorkspaceFixture(t, cwd, "verify.cjs", `
				const fs = require("node:fs")
				const marker = process.env.FETCHGATE_NPM_MARKER
				if (!fs.existsSync("node_modules/sample-main/package.json")) fs.writeFileSync(marker, "missing")
				fs.writeFileSync(marker, require("sample-main"))
			`)
			if tc.cmd == "ci --dry-run" {
				// 部分 npm 即使预演也会清空旧目录。用同版本原生命令确定脚本实际能否读到旧包。
				ref := t.TempDir()
				if err := os.CopyFS(ref, os.DirFS(cwd)); err != nil {
					t.Fatal(err)
				}
				nativeCI(t, ref, "--dry-run", "--offline")
				if _, err := os.Stat(filepath.Join(ref, "node_modules/sample-main/package.json")); os.IsNotExist(err) {
					tc.want, tc.marker = ChildFailure, "missing"
				} else if err != nil {
					t.Fatal(err)
				}
			}
			old := Package{"sample-main", "0.1.0"}
			r, queries := runNpmFixture(t, p, cwd, strings.Fields(tc.cmd), old)
			b, err := os.ReadFile(marker)
			if r.ExitCode != tc.want || queries[old] != (tc.want == Deny) || !queries[Package{"sample-main", "1.0.0"}] ||
				string(b) != tc.marker || tc.marker == "" && !os.IsNotExist(err) {
				t.Fatalf("脚本读取 %q，外查 %v，结果 %+v", b, queries, r)
			}
		})
	}
}

// 根脚本通过 npm 创建的工作区链接加载依赖。升级前后脚本可能读到不同版本。
func TestNpmWorkspaceDiskVersion(t *testing.T) {
	isolatedNpmEnv(t)
	version, err := InstalledNpmVersion(context.Background(), isolatedNpmProject(t))
	if err != nil {
		t.Fatal(err)
	}
	npm12 := strings.HasPrefix(version, "12.")
	for _, tc := range []struct {
		cmd, event string
		oldVisible bool
	}{
		{"install", "preinstall", npm12},
		{"install", "extension", true},
		{"install --dry-run", "postinstall", true},
		{"install --package-lock-only", "postinstall", true},
		{"install", "postinstall", false},
	} {
		t.Run(tc.cmd+"/"+tc.event, func(t *testing.T) {
			if tc.event == "extension" && !npm12 {
				t.Skip("仅 npm 12 加载项目扩展")
			}
			cwd, p, marker := scriptProject(t)
			root := `{"name":"demo","workspaces":["packages/*"],"dependencies":{"client":"1.0.0","sample-main":"1.0.0"},"scripts":{%q:"node verify.cjs"}}`
			writeWorkspaceFixture(t, cwd, "package.json", fmt.Sprintf(root, tc.event))
			writeWorkspaceFixture(t, cwd, "packages/client/package.json", `{"name":"client","version":"1.0.0","dependencies":{"sample-main":"1.0.0"}}`)
			writeWorkspaceFixture(t, cwd, "packages/client/index.js", `module.exports=require("sample-main")`)
			if r, _ := runNpmFixture(t, p, cwd, []string{"install", "--ignore-scripts"}, Package{}); r.ExitCode != Allow {
				t.Fatal("工作区初始化失败", r)
			}
			writeWorkspaceFixture(t, cwd, "packages/client/node_modules/sample-main/package.json", `{"name":"sample-main","version":"0.1.0"}`)
			writeWorkspaceFixture(t, cwd, "packages/client/node_modules/sample-main/index.js", `module.exports="old"`)
			writeWorkspaceFixture(t, cwd, "verify.cjs", `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER,require("client"))`)
			if tc.event == "extension" {
				writeWorkspaceFixture(t, cwd, ".npm-extension.cjs", `require("./verify.cjs");exports.transformManifest=p=>p`)
			}
			old := Package{"sample-main", "0.1.0"}
			r, queries := runNpmFixture(t, p, cwd, strings.Fields(tc.cmd), old)
			b, err := os.ReadFile(marker)
			if tc.oldVisible {
				if r.ExitCode != Deny || !queries[old] || !os.IsNotExist(err) {
					t.Fatalf("工作区旧依赖未在执行前拦截，标记 %q，外查 %v，结果 %+v", b, queries, r)
				}
			} else if r.ExitCode != Allow || queries[old] || string(b) != "parent" {
				t.Fatalf("正常升级应使用新版，标记 %q，外查 %v，结果 %+v", b, queries, r)
			}
		})
	}
}

func TestNpmDisabledWorkspaces(t *testing.T) {
	isolatedNpmEnv(t)
	cwd, p, marker := scriptProject(t)
	writeWorkspaceFixture(t, cwd, "node_modules/residue/package.json", `{"name":"residue","version":"1.0.0"}`)
	writeWorkspaceFixture(t, cwd, "node_modules/residue/index.js", `module.exports="old"`)
	writeWorkspaceFixture(t, cwd, "verify.cjs", `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER,require("residue"))`)
	old := Package{"residue", "1.0.0"}
	r, queries := runNpmFixture(t, p, cwd, []string{"install", "--workspaces=false"}, old)
	if _, err := os.Stat(marker); r.ExitCode != Deny || !queries[old] || !os.IsNotExist(err) {
		t.Fatalf("未声明工作区也会保留旧包，外查 %v，结果 %+v", queries, r)
	}
}

func TestNpmRetainedDigest(t *testing.T) {
	isolatedNpmEnv(t)
	for _, cmd := range []string{"install", "add sample-inner --ignore-scripts", "install --dry-run", "install --package-lock-only"} {
		t.Run(cmd, func(t *testing.T) {
			cwd, p, marker := scriptProject(t)
			nativeCI(t, cwd)
			raw, err := os.ReadFile(filepath.Join(cwd, "node_modules", ".package-lock.json"))
			var hidden installedLock
			if err != nil || json.Unmarshal(raw, &hidden) != nil || hidden.Packages["node_modules/sample-main"].Integrity == "" {
				t.Fatal("未生成含摘要的 npm 隐藏锁", err)
			}
			p.DenyRules = []DenyRule{{ID: "blocked", SHA512: hidden.Packages["node_modules/sample-main"].Integrity}}
			writeWorkspaceFixture(t, cwd, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"sample-main":"1.0.0"}},"node_modules/sample-main":{"version":"1.0.0"}}}`)
			r, _ := runNpmFixture(t, p, cwd, strings.Fields(cmd), Package{})
			if _, err := os.Stat(marker); r.ExitCode != Deny || len(r.Findings) != 1 || r.Findings[0].Rule != "operator-deny-digest" || !os.IsNotExist(err) {
				t.Fatal("应在脚本执行前按复用包的原始摘要拒绝", r, err)
			}
		})
	}
}

// ci 会重新交付包体，即使同名同版本也不能把旧目录的摘要套到新包上。
func TestNpmReplacedDigest(t *testing.T) {
	isolatedNpmEnv(t)
	cwd, p, marker := scriptProject(t)
	old := digest([]byte("previous"))
	p.DenyRules = []DenyRule{{ID: "blocked", SHA512: old}}
	writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"name":"sample-main","version":"1.0.0"}`)
	writeWorkspaceFixture(t, cwd, "node_modules/.package-lock.json", fmt.Sprintf(`{"lockfileVersion":3,"packages":{"node_modules/sample-main":{"version":"1.0.0","integrity":%q}}}`, old))
	r, _ := runNpmFixture(t, p, cwd, []string{"ci", "--workspaces=false"}, Package{})
	if b, err := os.ReadFile(marker); r.ExitCode != Allow || r.Metrics.VerifiedDeliveries != 1 || err != nil || string(b) != "executed" {
		t.Fatal("旧摘要不应拦截重新安装的包", r, err)
	}
}

func TestNpmWorkspaceScript(t *testing.T) {
	isolatedNpmEnv(t)
	for _, tc := range []struct {
		cmd, script string
		want        int
	}{
		{"install -w client", "root", Deny},
		{"install -w client", "client", Deny},
		{"install --workspaces=false", "root", Deny},
		{"install -w client --include-workspace-root", "", Deny},
		{"install -w client", "", Allow},
		{"install -w client", "safe", Allow},
	} {
		t.Run(tc.cmd+"/"+tc.script, func(t *testing.T) {
			cwd, p, marker := scriptProject(t)
			writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"name":"sample-main","version":"1.0.0"}`)
			writeWorkspaceFixture(t, cwd, "node_modules/sample-main/index.js", `module.exports="parent"`)
			writeWorkspaceFixture(t, cwd, "packages/unselected/package.json", `{"name":"unselected","version":"1.0.0"}`)
			writeWorkspaceFixture(t, cwd, "packages/unselected/node_modules/unrelated/package.json", `{"name":"unrelated","version":"1.0.0"}`)
			deps := `,"dependencies":{"sample-main":"1.0.0"}`
			root, client := deps, ""
			if tc.cmd == "install --workspaces=false" {
				root, client = "", deps
			}
			switch tc.script {
			case "root", "safe":
				root += `,"scripts":{"postinstall":"node verify.cjs"}`
			case "client":
				client += `,"scripts":{"prepare":"node verify.cjs"}`
				writeWorkspaceFixture(t, cwd, "packages/client/verify.cjs", `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER,require("sample-main"))`)
			}
			writeWorkspaceFixture(t, cwd, "package.json", `{"name":"demo","version":"1.0.0","workspaces":["packages/*"]`+root+"}")
			writeWorkspaceFixture(t, cwd, "packages/client/package.json", `{"name":"client","version":"1.0.0"`+client+"}")
			main := Package{"sample-main", "1.0.0"}
			bad := main
			if tc.script == "safe" {
				bad = Package{"unrelated", "1.0.0"}
			}
			r, queries := runNpmFixture(t, p, cwd, strings.Fields(tc.cmd), bad)
			_, err := os.Stat(marker)
			if r.ExitCode != tc.want || queries[main] != (tc.want == Deny || tc.script == "safe") ||
				len(queries) > 1 || (tc.script == "safe") != (err == nil) {
				t.Fatalf("脚本标记 %v，外查 %v，结果 %+v", err, queries, r)
			}
		})
	}
}

// 扩展导入和早期 preinstall 不能抢在实际目录的检查之前。
func TestNpmEarlyLoad(t *testing.T) {
	isolatedNpmEnv(t)
	version, err := InstalledNpmVersion(context.Background(), isolatedNpmProject(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(version, "12.") {
		t.Skip("npm 12 才有早期扩展及根 preinstall")
	}
	for _, tc := range []struct {
		mode, cmd string
		want      int
	}{
		{"default", "install", Deny},
		{"configured", "update sample-main", Deny},
		{"module", "add sample-main@1.0.0", Deny},
		{"ignored", "install --ignore-extension", Allow},
		{"ignored", "install --ignore-scripts", Allow},
		{"safe", "install", Allow},
		{"digest", "install", Deny},
		{"digest-upgrade", "install", Deny},
	} {
		t.Run(tc.mode+"/"+tc.cmd, func(t *testing.T) {
			cwd, p, marker := scriptProject(t)
			nativeCI(t, cwd)
			bad := Package{"sample-main", "1.0.0"}
			root := `{"name":"demo","version":"1.0.0","dependencies":{"sample-main":"1.0.0"}`
			byDigest := strings.HasPrefix(tc.mode, "digest")
			if byDigest {
				raw, err := os.ReadFile(filepath.Join(cwd, "package-lock.json"))
				var lock installedLock
				if err != nil || json.Unmarshal(raw, &lock) != nil {
					t.Fatal("无法读取实际安装的锁")
				}
				installed := lock.Packages["node_modules/sample-main"].Integrity
				p.DenyRules = []DenyRule{{ID: "denied", SHA512: installed}}
				if tc.mode == "digest-upgrade" {
					// 新锁已替换，旧摘要只剩在 npm 安装时生成的隐藏锁中。
					root = strings.ReplaceAll(root, "1.0.0", "2.0.0")
					next := strings.NewReplacer("1.0.0", "2.0.0", installed, digest([]byte("new"))).Replace(string(raw))
					writeWorkspaceFixture(t, cwd, "package-lock.json", next)
				}
				bad = Package{}
				root += `,"scripts":{"preinstall":"node verify.cjs"}`
			} else {
				file, code := ".npm-extension.cjs", `require("./verify.cjs");exports.transformManifest=p=>p`
				if tc.mode == "configured" {
					file = "cfg.cjs"
					writeWorkspaceFixture(t, cwd, ".npmrc", "extension-file=cfg.cjs\n")
				}
				if tc.mode == "module" {
					file, code = ".npm-extension.mjs", `import "./verify.cjs";export const transformManifest=p=>p`
				}
				writeWorkspaceFixture(t, cwd, file, code)
				if tc.want == Allow {
					bad = Package{}
				}
			}
			writeWorkspaceFixture(t, cwd, "package.json", root+"}")
			r, queries := runNpmFixture(t, p, cwd, strings.Fields(tc.cmd), bad)
			_, err := os.Stat(marker)
			if r.ExitCode != tc.want || (err == nil) != (tc.mode == "safe") ||
				byDigest && (len(r.Findings) != 1 || r.Findings[0].Rule != "operator-deny-digest") {
				t.Fatalf("脚本标记 %v，外查 %v，结果 %+v", err, queries, r)
			}
		})
	}
}

func TestNpmDevEnginesManager(t *testing.T) {
	isolatedNpmEnv(t)
	for _, tc := range []struct {
		manager string
		want    int
	}{
		{`{"name":"pnpm","onFail":"ignore"}`, Review},
		{`[{"name":"yarn","onFail":"warn"}]`, Review},
		{`[{"name":"pnpm","onFail":"ignore"},{"name":"npm"}]`, Allow},
		{`{"name":"npm"}`, Allow},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			registry := "http://127.0.0.1:1/repo/"
			t.Setenv("npm_config_registry", registry)
			writeWorkspaceFixture(t, cwd, "package.json", `{"name":"demo","devEngines":{"packageManager":`+tc.manager+"}}")
			r, queries := runNpmFixture(t, fixturePolicy(t, registry), cwd, []string{"install"}, Package{})
			_, err := os.Stat(filepath.Join(cwd, "package-lock.json"))
			if r.ExitCode != tc.want || len(queries) != 0 || (err == nil) != (tc.want == Allow) ||
				tc.want == Review && (len(r.Findings) != 1 || r.Findings[0].Rule != "unsupported-or-conflicting-package-manager-lock") {
				t.Fatalf("项目锁 %v，外查 %v，结果 %+v", err, queries, r)
			}
		})
	}
}

// 同时检查已有目录、隐藏锁、主锁和脚本加载的版本，避免只凭 npm 退出码和新锁判断升级成功。
func TestNpmInstalledUpgrade(t *testing.T) {
	isolatedNpmEnv(t)
	for _, mode := range []string{"manifest", "explicit", "no-save", "preinstall", "option-preinstall", "omit-preinstall", "orphan-preinstall", "new-denied"} {
		t.Run(mode, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			retryTestCache(t, t.TempDir())
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			registry := srv.URL + "/repo/"
			t.Setenv("npm_config_registry", registry)
			p, err := ParsePolicy([]byte(fmt.Sprintf(`{"version":"fixture","registry":%q,"onlinePublic":true}`, registry)))
			if err != nil {
				t.Fatal(err)
			}
			args := npmProject(t, cwd, "replace-dev", registry, mux)
			marker := filepath.Join(cwd, "loaded.txt")
			t.Setenv("FETCHGATE_NPM_MARKER", marker)
			const pkg = "node_modules/sample-main/package.json"
			const hidden = "node_modules/.package-lock.json"
			writeWorkspaceFixture(t, cwd, pkg, `{"name":"sample-main","version":"0.1.0"}`)
			writeWorkspaceFixture(t, cwd, "node_modules/sample-main/index.js", `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER,"old");throw Error("old")`)
			read := func(file string) string {
				raw, err := os.ReadFile(filepath.Join(cwd, file))
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			oldLock := read("package-lock.json")
			writeWorkspaceFixture(t, cwd, hidden, oldLock)
			_, cli, err := selectedNpmCLI(context.Background(), cwd, os.Environ(), false)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(filepath.Dir(cli), "..", "package.json"))
			var cliPackage Package
			if err != nil || json.Unmarshal(raw, &cliPackage) != nil {
				t.Fatal("无法读取 npm 版本")
			}
			// 仅用于对比各版本原生命令的预期顺序，生产代码直接观察实际脚本调用。
			major, _, _ := strings.Cut(cliPackage.Version, ".")
			early := major >= "12"
			if mode == "no-save" {
				args = []string{"install", "--no-save", "sample-main@1.0.0"}
			} else if mode != "explicit" {
				args = []string{"install"}
				root := read("package.json")
				if strings.HasSuffix(mode, "preinstall") {
					root = strings.ReplaceAll(root, "postinstall", "preinstall")
					if mode == "option-preinstall" {
						args = append(args, "--maxsockets", "15")
					}
				}
				if mode == "orphan-preinstall" {
					// 清单移除了依赖，但提前执行的根脚本仍可从旧目录加载它。
					root = `{"name":"app","version":"1.0.0","scripts":{"preinstall":"node verify.cjs"}}`
				}
				if mode == "omit-preinstall" || mode == "orphan-preinstall" {
					writeWorkspaceFixture(t, cwd, "verify.cjs", `if (require("node:fs").existsSync("node_modules/sample-main/package.json")) require("sample-main")`)
					args = append(args, "--omit=dev")
				} else {
					root = strings.ReplaceAll(root, "0.1.0", "1.0.0")
				}
				writeWorkspaceFixture(t, cwd, "package.json", root)
			}
			bad := Package{"sample-main", "0.1.0"}
			if mode == "new-denied" {
				bad.Version = "1.0.0"
			}
			r, queries := runNpmFixture(t, p, cwd, args, bad)
			if mode == "new-denied" || early && (strings.HasSuffix(mode, "preinstall")) {
				_, err := os.Stat(marker)
				if r.ExitCode != Deny || !queries[bad] || !os.IsNotExist(err) || read(hidden) != oldLock || read("package-lock.json") != oldLock || !strings.Contains(read(pkg), "0.1.0") {
					t.Fatalf("检测前已执行脚本、改变项目或漏查，外查 %v，结果 %+v", queries, r)
				}
				return
			}
			if mode == "omit-preinstall" || mode == "orphan-preinstall" {
				if _, err := os.Stat(filepath.Join(cwd, pkg)); r.ExitCode != Allow || queries[bad] || !os.IsNotExist(err) {
					t.Fatalf("不应阻拦已省略且脚本无法加载的依赖，外查 %v，结果 %+v", queries, r)
				}
				return
			}
			var installed Package
			if r.ExitCode != Allow || queries[bad] || !queries[Package{"sample-main", "1.0.0"}] || json.Unmarshal([]byte(read(pkg)), &installed) != nil || installed.Version != "1.0.0" {
				t.Fatalf("未正确升级，磁盘版本 %v，外查 %v，结果 %+v", installed, queries, r)
			}
			if mode == "no-save" {
				if read("package-lock.json") != oldLock {
					t.Fatal("--no-save 安装改变了项目锁")
				}
				return
			}
			for _, file := range []string{"package-lock.json", hidden} {
				var l installedLock
				if json.Unmarshal([]byte(read(file)), &l) != nil || l.Packages["node_modules/sample-main"].Version != installed.Version {
					t.Fatalf("%s 与磁盘版本不一致", file)
				}
			}
			if mode != "explicit" && read("loaded.txt") != "executed" {
				t.Fatal("安全升级没有正常执行项目脚本")
			}
		})
	}
}

// 复现安装验收的空项目，覆盖旧版 npm 未传 workspaces 的路径。
func TestEmptyInstallWithoutWorkspaceSelection(t *testing.T) {
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	const registry = "https://registry.npmjs.org/"
	t.Setenv("npm_config_registry", registry)
	writeWorkspaceFixture(t, cwd, "package.json", `{"name":"empty-check","version":"1.0.0","private":true}`)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var stderr strings.Builder
	r := Run(ctx, fixturePolicy(t, registry), cwd, []string{"install", "--ignore-scripts", "--offline"}, io.Discard, &stderr)
	if r.ExitCode != Allow || r.Metrics == nil || r.Metrics.RegistryRequests != 0 || r.Metrics.TarballRequests != 0 || r.Metrics.PublicEvidenceRequests != 0 {
		t.Fatalf("空项目安装异常 %+v %s", r, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(cwd, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
}

// 对照 npm 的实际落盘结果，验证锁和安装目录发生变化时仍只检查本次涉及的坐标。
func TestNativePlan(t *testing.T) {
	isolatedNpmEnv(t)
	for _, mode := range []string{"update", "unlocked-upgrade", "workspace-add", "alias", "optional-block", "other-platform", "ci-orphan", "ci-before-clean", "scope-route", "official-metadata", "official-disabled", "official-lock", "changed-hidden-lock", "reused-name", "missing-name", "omit-dev", "workspace-omit-dev"} {
		t.Run(mode, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			retryTestCache(t, t.TempDir())
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			registry := srv.URL + "/repo/"
			t.Setenv("npm_config_registry", registry)
			marker := filepath.Join(cwd, "script.marker")
			t.Setenv("FETCHGATE_NPM_MARKER", marker)
			cfg := Policy{Version: "fixture", Registry: registry, OnlinePublic: true}
			npmProject(t, cwd, "history", registry, mux)
			main := Package{"sample-main", "1.0.0"}
			inner := Package{"sample-inner", "1.0.0"}
			old := Package{"sample-main", "0.1.0"}
			expected := []Package{main}
			bad := old
			args := []string{"install"}
			code := Allow
			write := func(file string, v any) {
				data, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				writeWorkspaceFixture(t, cwd, file, string(data))
			}
			root := map[string]any{"name": "project", "version": "1.0.0", "private": true, "scripts": map[string]string{"postinstall": "node marker.cjs"}}
			writeWorkspaceFixture(t, cwd, "marker.cjs", `require('node:fs').writeFileSync(process.env.FETCHGATE_NPM_MARKER,'executed')`)
			deps := map[string]string{main.Name: main.Version}
			root["dependencies"] = deps
			lock := map[string]any{"": root}
			locked := func(k Package, base string) map[string]any {
				contents := map[string]string{"package/index.js": `module.exports="parent"`, "package/package.json": fmt.Sprintf(`{"name":%q,"version":%q}`, k.Name, k.Version)}
				body := tarBytes(t, contents)
				file := k.Name + "/-/" + filepath.Base(k.Name) + "-" + k.Version + ".tgz"
				if k.Name == "sample-mirror" || mode == "ci-orphan" {
					mux.HandleFunc("/repo/"+file, func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
				}
				return map[string]any{"version": k.Version, "resolved": base + file, "integrity": digest(body)}
			}
			switch mode {
			case "update", "unlocked-upgrade":
				deps[main.Name] = "*"
				writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"name":"sample-main","version":"0.1.0"}`)
				if mode == "update" {
					args = []string{"update", main.Name}
					lock["node_modules/"+main.Name] = map[string]string{"version": old.Version}
				} else {
					args = []string{"add", main.Key()}
				}
			case "workspace-add":
				delete(root, "dependencies")
				root["workspaces"] = []string{"packages/*"}
				writeWorkspaceFixture(t, cwd, "packages/client/package.json", `{"name":"client","private":true}`)
				writeWorkspaceFixture(t, cwd, "packages/misc/README.md", "无清单的目录")
				writeWorkspaceFixture(t, cwd, "packages/other/package.json", `{"name":"other","version":"1.0.0","dependencies":{"sample-inner":"1.0.0"}}`)
				args = []string{"add", "-w", "client", "-D", main.Key()}
				bad = inner
			case "alias":
				root["dependencies"] = map[string]string{"fake-name": "npm:" + main.Key()}
				code, bad = Deny, main
			case "optional-block":
				root["optionalDependencies"] = map[string]string{inner.Name: inner.Version}
				expected = append(expected, inner)
				code, bad = Deny, inner
			case "other-platform":
				delete(root, "dependencies")
				k := Package{"sample-mirror", "1.0.0"}
				root["optionalDependencies"] = map[string]string{k.Name: k.Version}
				entry := locked(k, registry)
				entry["optional"] = true
				entry["os"] = []string{"darwin"}
				lock["node_modules/"+k.Name] = entry
				expected = nil
				bad = k
				args = []string{"ci"}
			case "reused-name":
				lock["node_modules/"+main.Name] = locked(main, registry)
				writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"name":"sample-inner","version":"1.0.0"}`)
				cfg.SkipPackages = []string{main.Name}
				code, expected, bad = Deny, []Package{inner}, inner
			case "missing-name":
				lock["node_modules/"+main.Name] = locked(main, registry)
				writeWorkspaceFixture(t, cwd, "node_modules/sample-main/package.json", `{"version":"1.0.0"}`)
				code = Review
			case "ci-orphan":
				// npm 对未被引用的锁条目的处理会随版本变化，先用同一个原生 npm 取得实际安装清单。
				direct := Package{"fixture-defined", "1.0.0"}
				bad = Package{"fixture-extra", "1.0.0"}
				root["dependencies"] = map[string]string{direct.Name: direct.Version}
				lock["node_modules/"+direct.Name] = locked(direct, registry)
				lock["node_modules/"+bad.Name] = locked(bad, registry)
				args = []string{"ci"}
				write("reference/package.json", root)
				write("reference/package-lock.json", map[string]any{"lockfileVersion": 3, "packages": lock})
				ref := filepath.Join(cwd, "reference")
				nativeCI(t, ref, "--cache", t.TempDir())
				expected = []Package{direct}
				if _, err := os.Stat(filepath.Join(ref, "node_modules", bad.Name, "package.json")); err == nil {
					expected = append(expected, bad)
					code = Deny
				} else if !os.IsNotExist(err) {
					t.Fatal(err)
				}
			case "ci-before-clean":
				writeWorkspaceFixture(t, cwd, "node_modules/existing/sentinel", "keep")
				lock["node_modules/"+main.Name] = locked(main, registry)
				args = []string{"ci"}
				code, bad = Deny, main
			case "scope-route":
				cfg.ScopeRegistries = map[string]string{"@corp": srv.URL + "/corp/"}
				cfg.SkipPackages = []string{"@corp/*"}
				k := Package{"@corp/private", "1.0.0"}
				deps[k.Name] = k.Version
				lock["node_modules/"+main.Name] = locked(main, registry)
				lock["node_modules/"+k.Name] = locked(k, registry)
				args = []string{"ci"}
				code, expected = Review, nil
			case "official-metadata", "official-disabled":
				k := Package{"sample-mirror", "1.0.0"}
				root["dependencies"] = map[string]string{k.Name: k.Version}
				entry := locked(k, "https://registry.npmjs.org/")
				mux.HandleFunc("/repo/"+k.Name, func(w http.ResponseWriter, r *http.Request) {
					fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":%q,"version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, k.Name, k.Name, entry["resolved"], entry["integrity"])
				})
				expected = []Package{k}
				if mode == "official-disabled" {
					args = append(args, "--replace-registry-host=never")
					code, expected = Review, nil
				}
			case "official-lock", "changed-hidden-lock":
				k := Package{"sample-mirror", "1.0.0"}
				root["dependencies"] = map[string]string{k.Name: k.Version}
				expected = []Package{k}
				lock["node_modules/"+k.Name] = locked(k, "https://registry.npmjs.org/")
				if mode == "official-lock" {
					args = []string{"ci", "--maxsockets", "15"}
				} else {
					writeWorkspaceFixture(t, cwd, "node_modules/sample-mirror/package.json", `{"name":"sample-mirror","version":"0.1.0"}`)
					write("node_modules/.package-lock.json", map[string]any{"lockfileVersion": 3, "packages": lock})
				}
			case "omit-dev", "workspace-omit-dev":
				root["devDependencies"] = map[string]string{inner.Name: inner.Version}
				args = []string{"install", "--omit", "dev"}
				if mode == "workspace-omit-dev" {
					root["workspaces"] = []string{"packages/*"}
					writeWorkspaceFixture(t, cwd, "packages/client/package.json", `{"name":"client","version":"1.0.0"}`)
					args = append(args, "-w", "client", "--include-workspace-root")
				}
				bad = inner
			}
			write("package.json", root)
			if len(lock) > 1 {
				write("package-lock.json", map[string]any{"lockfileVersion": 3, "packages": lock})
			}
			raw, _ := json.Marshal(cfg)
			p, err := ParsePolicy(raw)
			if err != nil {
				t.Fatal(err)
			}
			r, queries := runNpmFixture(t, p, cwd, args, bad)
			if r.ExitCode != code || len(queries) != len(expected) || r.Metrics == nil || r.Metrics.OSVPackagesQueried != uint64(len(expected)) {
				t.Fatalf("外查 %v，预期 %v，结果 %+v", queries, expected, r)
			}
			for _, k := range expected {
				if !queries[k] {
					t.Fatal("漏查", k)
				}
			}
			if code != Allow {
				if _, err := os.Stat(marker); !os.IsNotExist(err) || r.Metrics.TarballRequests != 0 {
					t.Fatal("拒绝前已运行脚本或请求包体", r.Metrics)
				}
				if mode == "reused-name" && !slices.ContainsFunc(r.Findings, func(f Finding) bool {
					return f.Rule == "osv-malicious" && slices.Equal(f.Path, []string{"npm:" + bad.Key()})
				}) {
					t.Fatal("缺少实际复用包的风险明细", r)
				}
				if mode == "ci-orphan" && slices.ContainsFunc(r.Findings, func(f Finding) bool { return len(f.Path) > 0 }) {
					t.Fatal("不能把没有引入边的锁条目标记为根项目直接依赖")
				}
				if mode == "ci-before-clean" {
					if _, err := os.Stat(filepath.Join(cwd, "node_modules/existing/sentinel")); err != nil {
						t.Fatal("提前清空了旧依赖")
					}
				}
				if mode == "scope-route" && (r.Metrics.RegistryRequests != 0 || r.Findings[0].Rule != "unbound-lock-url-or-digest") {
					t.Fatal("路由冲突不应触发上游请求", r)
				}
				if mode == "missing-name" && (len(r.Findings) != 1 || r.Findings[0].Rule != "unknown-coordinate") {
					t.Fatal("清单损坏应报告明确的坐标错误", r)
				}
				return
			}
			for _, k := range expected {
				b, err := os.ReadFile(filepath.Join(cwd, "node_modules", k.Name, "package.json"))
				var disk Package
				if err != nil || json.Unmarshal(b, &disk) != nil || disk != k {
					t.Fatal("实际安装与检测不符", disk, k, err)
				}
			}
			if mode == "workspace-add" {
				b, _ := os.ReadFile(filepath.Join(cwd, "packages/client/package.json"))
				var pkg struct{ DevDependencies map[string]string }
				if json.Unmarshal(b, &pkg) != nil || pkg.DevDependencies[main.Name] == "" {
					t.Fatal("工作区未写入开发依赖")
				}
			}
			if mode == "other-platform" {
				if _, err := os.Stat(filepath.Join(cwd, "node_modules", bad.Name)); !os.IsNotExist(err) {
					t.Fatal("跨平台依赖被安装")
				}
			}
		})
	}
}

func TestNpmLegacyName(t *testing.T) {
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	retryTestCache(t, t.TempDir())
	k := Package{"MixedName", "1.0.0"}
	body := tarBytes(t, map[string]string{"package/package.json": `{"name":"MixedName","version":"1.0.0"}`})
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base := srv.URL + "/repo/"
	t.Setenv("npm_config_registry", base)
	mux.HandleFunc("/repo/MixedName", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"name":"MixedName","versions":{"1.0.0":{"name":"MixedName","version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`, base+"MixedName/-/MixedName-1.0.0.tgz", digest(body))
	})
	mux.HandleFunc("/repo/MixedName/-/MixedName-1.0.0.tgz", func(w http.ResponseWriter, _ *http.Request) { w.Write(body) })
	writeWorkspaceFixture(t, cwd, "package.json", `{"name":"demo","dependencies":{"MixedName":"1.0.0"}}`)
	p := fixturePolicy(t, base, "mixedname")
	p.OnlinePublic = true
	for _, cmd := range []string{"install", "ci --offline"} {
		r, queries := runNpmFixture(t, p, cwd, strings.Fields(cmd), Package{})
		if r.ExitCode != Allow || !queries[k] || len(queries) != 1 || r.Metrics.VerifiedDeliveries != 1 {
			t.Fatalf("%s 未保留真实包名，外查 %v，结果 %+v", cmd, queries, r)
		}
	}
	p = fixturePolicyWithRules(t, base, []DenyRule{{ID: "legacy", Name: k.Name, Version: k.Version}}, k.Name)
	r, queries := runNpmFixture(t, p, cwd, []string{"ci"}, Package{})
	if r.ExitCode != Deny || len(queries) != 0 || r.Findings[0].Rule != "operator-deny-coordinate" {
		t.Fatal("旧包名的白名单不得覆盖本地拒绝", r)
	}
}

// 由真实 npm 拆分参数，但在执行命令、请求元数据或清理 ci 目录之前校验位置参数。
func TestNpmPositionalArguments(t *testing.T) {
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	registry := "http://127.0.0.1:1/repo/"
	t.Setenv("npm_config_registry", registry)
	p := fixturePolicy(t, registry)
	writeWorkspaceFixture(t, cwd, "package.json", `{"name":"fixture","version":"1.0.0"}`)
	writeWorkspaceFixture(t, cwd, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{}}}`)
	for _, cmd := range []string{
		"add --omit dev", "add --maxsockets 15", "ci lib", "install foo local.tgz", "add file:./a",
		"add a git+https://example.invalid/a", "install https://mirror.invalid/foo.tgz", "add x@",
	} {
		r, queries := runNpmFixture(t, p, cwd, strings.Fields(cmd), Package{})
		if r.ExitCode != Review || len(r.Findings) != 1 || r.Findings[0].Rule != "unsupported-command-or-override" || len(queries) != 0 || r.Metrics.RegistryRequests != 0 {
			t.Fatalf("%s 的位置参数校验失败 %+v", cmd, r)
		}
	}
}

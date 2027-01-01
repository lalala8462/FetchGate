package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func isolatedNpmEnv(t *testing.T) {
	t.Helper()
	if _, _, e := npmCLI(); e != nil {
		t.Skip("npm unavailable")
	}
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "NPM_CONFIG_") || upper == "NODE_OPTIONS" || upper == "NODE_PATH" || upper == "NODE_TLS_REJECT_UNAUTHORIZED" || upper == "NO_PROXY" || upper == "HTTP_PROXY" || upper == "HTTPS_PROXY" {
			old, ok := os.LookupEnv(key)
			os.Unsetenv(key)
			t.Cleanup(func() {
				if ok {
					os.Setenv(key, old)
				} else {
					os.Unsetenv(key)
				}
			})
		}
	}
}
func isolatedNpmProject(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, key := range []string{"userconfig", "globalconfig"} {
		file := key + ".npmrc"
		writeWorkspaceFixture(t, root, file, "")
		t.Setenv("npm_config_"+key, filepath.Join(root, file))
	}
	t.Setenv("npm_config_cache", filepath.Join(root, "npm-cache"))
	cwd := filepath.Join(root, "project")
	if err := os.Mkdir(cwd, 0700); err != nil {
		t.Fatal(err)
	}
	return cwd
}

func TestActualNpmOSVBlock(t *testing.T) {
	isolatedNpmEnv(t)
	for _, c := range []struct {
		name, rule                                string
		malicious, unavailable, skip, changedBody bool
		want, hits                                int
	}{
		{name: "osv-unavailable", unavailable: true, want: Review, rule: "osv-network-unavailable"},
		{name: "mirror-clean", want: Allow, hits: 1},
		{name: "mirror-malicious", malicious: true, want: Deny, rule: "osv-malicious"},
		{name: "mirror-corrupt", changedBody: true, want: Deny, hits: 1, rule: "digest-mismatch"},
		{name: "skip-package", skip: true, want: Allow, hits: 1},
		{name: "skip-corrupt-package", skip: true, changedBody: true, want: Deny, hits: 1, rule: "digest-mismatch"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			k := Package{"fixture-osv-tool", "1.0.0"}
			body := tarBytes(t, map[string]string{"package/package.json": "{\"name\":\"fixture-osv-tool\",\"version\":\"1.0.0\",\"bin\":{\"fixture-osv-tool\":\"cli.js\"}}", "package/cli.js": "#!/usr/bin/env node\nrequire('node:fs').writeFileSync('executed.marker','synthetic');"})
			var hits atomic.Int32
			var registry string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, ".tgz") {
					hits.Add(1)
					if c.changedBody {
						w.Write([]byte("modified"))
					} else {
						w.Write(body)
					}
					return
				}
				if r.URL.Path != "/repo/"+k.Name {
					w.WriteHeader(404)
					return
				}
				m := map[string]any{"name": k.Name, "dist-tags": map[string]string{"latest": k.Version}, "versions": map[string]any{k.Version: map[string]any{"name": k.Name, "version": k.Version, "bin": map[string]string{k.Name: "cli.js"}, "dist": map[string]string{"tarball": registry + k.Name + "/-/" + k.Name + "-" + k.Version + ".tgz", "integrity": digest(body)}}}}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(m)
			}))
			defer server.Close()
			registry = server.URL + "/repo/"
			t.Setenv("npm_config_registry", registry)
			cfg := Policy{Version: "fixture", Registry: registry, OnlinePublic: true}
			args := []string{"install", k.Name}
			if c.skip {
				cfg.SkipPackages = []string{k.Key()}
			}
			raw, _ := json.Marshal(cfg)
			p, e := ParsePolicy(raw)
			if e != nil {
				t.Fatal(e)
			}
			modified := time.Now().UTC().Format(time.RFC3339)
			factory := func(p *Policy) *Gate {
				g := NewGate(p)
				g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
					switch r.URL.Host {
					case "api.osv.dev":
						if c.unavailable {
							return 429, "{}"
						}
						if r.Method == "POST" {
							if c.malicious {
								return 200, "{\"results\":[{\"vulns\":[{\"id\":\"MAL-FIXTURE-OSV\",\"modified\":\"" + modified + "\"}]}]}"
							}
							return 200, "{\"results\":[{}]}"
						}
						return 200, "{\"id\":\"MAL-FIXTURE-OSV\",\"modified\":\"" + modified + "\",\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"fixture-osv-tool\"},\"versions\":[\"1.0.0\"]}]}"
					default:
						t.Error("unexpected intelligence endpoint")
						return 500, ""
					}
				})
				return g
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			r := runWithGate(ctx, p, cwd, args, io.Discard, io.Discard, factory)
			if r.ExitCode != c.want || int(hits.Load()) != c.hits {
				t.Fatal(r, hits.Load())
			}
			if r.Metrics == nil || (r.Metrics.PublicEvidenceRequests == 0) != c.skip {
				t.Fatal("公网查询次数与白名单不符", r.Metrics)
			}
			if c.rule != "" {
				matched := false
				for _, f := range r.Findings {
					matched = matched || f.Rule == c.rule && f.ExitCode == c.want
				}
				if !matched {
					t.Fatal("不符合预期规则", c.rule, r.Findings)
				}
			}
			_, e = os.Stat(filepath.Join(cwd, "executed.marker"))
			if !os.IsNotExist(e) {
				t.Fatal("execution marker conflict", e)
			}
			if c.want == Allow && (r.Metrics.VerifiedDeliveries != 1 || len(r.Findings) != 0 || (r.Metrics.OSVPackagesQueried == 0) != c.skip) {
				t.Fatal("实际交付或白名单外查范围不符", r, r.Metrics)
			}
		})
	}
}

func TestActualNpmCI(t *testing.T) {
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	retryTestCache(t, t.TempDir())
	// 私有包在白名单中，其公开传递依赖仍需检查。包体顶层目录允许使用其他名称。
	const parent = `{"name":"@company/helper","version":"1.0.0","dependencies":{"fixture-leaf":"1.0.0"}}`
	const root = `{"name":"fixture-project","version":"1.0.0","allowScripts":{"fixture-leaf":true},"dependencies":{"@company/helper":"1.0.0"}}`
	helper := tarBytes(t, map[string]string{"package/package.json": parent})
	leaf := tarBytes(t, map[string]string{
		"leaf/package.json": `{"name":"fixture-leaf","version":"1.0.0","scripts":{"install":"node install.cjs"}}`,
		"leaf/install.cjs":  `require('node:fs').writeFileSync('installed.marker',process.env.npm_lifecycle_event)`,
	})
	const token = "fixture-secret-5729"
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("私服请求缺少认证")
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Vary", "Authorization")
		switch r.URL.Path {
		case "/repo/@company/helper/-/helper-1.0.0.tgz":
			w.Write(helper)
		case "/repo/fixture-leaf/-/fixture-leaf-1.0.0.tgz":
			w.Write(leaf)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	registry := server.URL + "/repo/"
	t.Setenv("npm_config_registry", registry)
	writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", strings.TrimPrefix(registry, "http:")+":_authToken="+token+"\n")
	writeWorkspaceFixture(t, cwd, "package.json", root)
	writeWorkspaceFixture(t, cwd, "package-lock.json", fmt.Sprintf(`{"lockfileVersion":3,"packages":{
		"":%s,
		"node_modules/@company/helper":{"version":"1.0.0","resolved":"%s@company/helper/-/helper-1.0.0.tgz","integrity":"%s","dependencies":{"fixture-leaf":"1.0.0"}},
		"node_modules/fixture-leaf":{"version":"1.0.0","resolved":"%sfixture-leaf/-/fixture-leaf-1.0.0.tgz","integrity":"%s","hasInstallScript":true}
	}}`, root, registry, digest(helper), registry, digest(leaf)))
	p := fixturePolicy(t, registry, "@company/*")
	p.OnlinePublic = true
	leafID := Package{"fixture-leaf", "1.0.0"}
	// 禁止缓存认证头不能让 --offline 在缺少包体时意外联网。
	if r, q := runNpmFixture(t, p, cwd, []string{"ci", "--offline"}, Package{}); r.ExitCode == Allow || !q[leafID] || hits.Load() != 0 {
		t.Fatal("离线缺包时应正常查公告且不访问仓库", r, q, hits.Load())
	}
	for _, bad := range []Package{leafID, leafID, {}, {}} {
		r, queries := runNpmFixture(t, p, cwd, []string{"ci"}, bad)
		if len(queries) != 1 || !queries[leafID] || r.Metrics == nil || r.Metrics.OSVPackagesChecked != 1 {
			t.Fatal("只应外查公开传递依赖", queries, r)
		}
		if bad == leafID {
			if r.ExitCode != Deny || r.ChildExitCode == 0 || hits.Load() != 0 || len(r.Findings) != 1 || r.Findings[0].Rule != "osv-malicious" {
				t.Fatal("重跑也必须在 npm 下载和脚本执行前拦截恶意依赖", r, hits.Load())
			}
			continue
		}
		if r.ExitCode != Allow || r.ChildExitCode != 0 || hits.Load() != 2 || r.Metrics.VerifiedDeliveries != 2 || len(r.Findings) != 0 {
			t.Fatal("两轮只下载一次，每轮都要重新校验", r, r.Metrics, hits.Load())
		}
		marker, err := os.ReadFile(filepath.Join(cwd, "node_modules", "fixture-leaf", "installed.marker"))
		if err != nil || string(marker) != "install" {
			t.Fatal("依赖安装脚本不符合预期", r.Findings, err)
		}
	}
	// 带认证的响应也能预热原生包体缓存，但不能将认证头写入缓存索引。
	nativeCI(t, cwd, "--offline")
	if err := filepath.WalkDir(os.Getenv("npm_config_cache"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if strings.Contains(string(data), token) {
			t.Error("npm 缓存内出现仓库令牌")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNpmAuditOption(t *testing.T) {
	isolatedNpmEnv(t)
	cwd, p, _ := scriptProject(t)
	bad := Package{"sample-main", "1.0.0"}
	for _, arg := range []string{"--audit=true", "--audit=false", "--no-audit"} {
		r, q := runNpmFixture(t, p, cwd, []string{"install", arg}, bad)
		if r.Metrics == nil || r.Metrics.RegistryRequests != 0 {
			t.Fatal("应在访问仓库前停止", arg, r)
		}
		if arg == "--audit=true" {
			if r.ExitCode != Review || len(q) != 0 {
				t.Fatal("显式开启 npm 审计不得发起请求", r)
			}
		} else if r.ExitCode != Deny || !q[bad] {
			t.Fatal("关闭 npm 审计仍须在下载前检查公告", arg, q, r)
		}
	}
}

// 仓库第一次返回 503，分别验证 npm 的配置和命令行覆盖。
func TestNpmRegistryRetry(t *testing.T) {
	isolatedNpmEnv(t)
	t.Setenv("npm_config_fetch_retries", "1")
	t.Setenv("npm_config_fetch_retry_mintimeout", "5")
	t.Setenv("npm_config_fetch_retry_maxtimeout", "10")
	for _, tc := range []struct {
		name, path string
		want       int
		hits       int32
	}{
		{"metadata", "/repo/sample-main", Allow, 2},
		{"tarball", "/repo/sample-main/-/sample-main-1.0.0.tgz", Allow, 2},
		{"disabled", "/repo/sample-main", ChildFailure, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			mux := http.NewServeMux()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.path && hits.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				mux.ServeHTTP(w, r)
			}))
			defer srv.Close()
			registry := srv.URL + "/repo/"
			t.Setenv("npm_config_registry", registry)
			args := append(npmProject(t, cwd, "history", registry, mux), "--ignore-scripts")
			if tc.name == "disabled" {
				args = append(args, "--fetch-retries=0")
			}
			p := fixturePolicy(t, registry)
			p.OnlinePublic = true
			r, queries := runNpmFixture(t, p, cwd, args, Package{})
			if r.ExitCode != tc.want || hits.Load() != tc.hits {
				t.Fatalf("仓库请求 %d 次，结果 %+v", hits.Load(), r)
			}
			if tc.want == Allow && (!queries[Package{"sample-main", "1.0.0"}] || r.Metrics.VerifiedDeliveries != 1) {
				t.Fatal("重试成功后仍须完成公告和包体检查", queries, r.Metrics)
			}
		})
	}
}

func TestNativeCacheBundle(t *testing.T) {
	testNativeCacheBundle(t, "")
	t.Run("UTF8-BOM", func(t *testing.T) { testNativeCacheBundle(t, "\uFEFF") })
}

// 锁中没有随包依赖，外层又是白名单可选包，必须在热缓存解包前识别并阻止脚本。
func testNativeCacheBundle(t *testing.T, bom string) {
	isolatedNpmEnv(t)
	retryTestCache(t, t.TempDir())
	cache := t.TempDir()
	const root = `{"name":"demo","version":"1.0.0","optionalDependencies":{"helper":"1.0.0"},"allowScripts":{"helper":true},"scripts":{"postinstall":"node mark.cjs"}}`
	const mark = `require("node:fs").writeFileSync(process.env.FETCHGATE_NPM_MARKER, "executed")`
	body := tarBytes(t, map[string]string{
		"package/package.json":                   bom + `{"name":"helper","version":"1.0.0","dependencies":{"leaf":"1.0.0"},"bundleDependencies":["leaf"],"scripts":{"install":"node mark.cjs"}}`,
		"package/mark.cjs":                       mark,
		"package/node_modules/leaf/package.json": bom + `{"name":"leaf","version":"1.0.0"}`,
	})
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(body)
	}))
	defer server.Close()
	registry := server.URL + "/repo/"
	t.Setenv("npm_config_registry", registry)
	p := fixturePolicy(t, registry, "helper")
	p.OnlinePublic = true
	project := func() string {
		cwd := isolatedNpmProject(t)
		t.Setenv("npm_config_cache", cache)
		t.Setenv("FETCHGATE_NPM_MARKER", filepath.Join(cwd, "executed.marker"))
		writeWorkspaceFixture(t, cwd, "package.json", root)
		writeWorkspaceFixture(t, cwd, "mark.cjs", mark)
		writeWorkspaceFixture(t, cwd, "package-lock.json", fmt.Sprintf(`{"lockfileVersion":3,"packages":{
			"":%s,"node_modules/helper":{"version":"1.0.0","optional":true,"hasInstallScript":true,
			"resolved":"%shelper/-/helper-1.0.0.tgz","integrity":"%s"}}}`, root, registry, digest(body)))
		return cwd
	}
	nativeCI(t, project())
	leaf := Package{"leaf", "1.0.0"}
	for _, bad := range []Package{{}, leaf} {
		cwd := project()
		// 用户配置与预热缓存一致，项目配置不能把 npm 缓存改到项目里。
		t.Setenv("npm_config_cache", "")
		writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", "cache="+filepath.ToSlash(cache)+"\n")
		writeWorkspaceFixture(t, cwd, ".npmrc", "cache=./project-cache\n")
		r, q := runNpmFixture(t, p, cwd, []string{"ci", "--offline"}, bad)
		if _, err := os.Stat(filepath.Join(cwd, "project-cache")); !os.IsNotExist(err) {
			t.Fatal("不应创建项目指定的缓存目录", err)
		}
		if hits.Load() != 1 || len(q) != 1 || !q[leaf] || r.Metrics == nil {
			t.Fatal("缓存命中必须复查随包依赖", hits.Load(), q, r)
		}
		_, script := os.Stat(filepath.Join(cwd, "executed.marker"))
		_, file := os.Stat(filepath.Join(cwd, "node_modules/helper/package.json"))
		if bad == leaf {
			if r.ExitCode != Deny || len(r.Findings) != 1 || r.Findings[0].Rule != "osv-malicious" || r.Metrics.VerifiedDeliveries != 0 || !os.IsNotExist(script) || !os.IsNotExist(file) {
				t.Fatal("恶意随包依赖应在解包和执行脚本前被拒绝", r, script, file)
			}
		} else if r.ExitCode != Allow || r.Metrics.VerifiedDeliveries != 1 || script != nil || file != nil {
			t.Fatal("安全包应正常解包和执行脚本", r, script, file)
		}
	}
}

func writeWorkspaceFixture(t *testing.T, cwd, name, body string) {
	t.Helper()
	file := filepath.Join(cwd, name)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

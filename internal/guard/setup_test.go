package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSetupPolicy(t *testing.T) {
	const main = "https://mirror.example.invalid/npm/"
	const other = "http://repo.example.invalid:8081/repository/group/"
	var out, preview bytes.Buffer
	data, _ := json.Marshal(registrySelection{main, map[string]string{"@corp": other, "@docs": other, "@same": main}})
	if err := SetupPolicy(bytes.NewReader(data), &out, &preview); err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(out.Bytes())
	if err != nil || p.SkipPackages == nil || len(p.SkipPackages) != 0 {
		t.Fatal("新策略应只创建空的长期白名单", err)
	}
	if err != nil || p.Registry != main || p.ScopeRegistries["@corp"] != other || !p.OnlinePublic {
		t.Fatal("首次安装的仓库、查询范围或授权错误", err)
	}
	for _, label := range []string{main, other, "@corp", "@docs", "@same"} {
		if !strings.Contains(preview.String(), label) {
			t.Fatal("确认前必须展示所有仓库和作用域", label)
		}
	}
	if !p.OnlinePublic {
		t.Fatal("应开启外查")
	}
	cfg := map[string]any{"registry": strings.TrimSuffix(main, "/"), "@corp:registry": strings.TrimSuffix(other, "/"), "strict-ssl": true}
	if !checkConfig(p, cfg) {
		t.Fatal("原生 npm 仓库缺省末尾斜杠时也应匹配")
	}
	cfg["@corp:registry"] = other + "other"
	if checkConfig(p, cfg) {
		t.Fatal("不同仓库路径不能匹配")
	}
	cfg["@corp:registry"], cfg["@docs:registry"], cfg["@other:registry"] = other, other, main
	if !checkConfig(p, cfg) {
		t.Fatal("未按确认的作用域选择仓库")
	}
	cfg["@corp:registry"] = main
	if checkConfig(p, cfg) {
		t.Fatal("项目不能将私有作用域改到主仓")
	}
	cfg["@corp:registry"], cfg["@unbound:registry"] = other, other
	if checkConfig(p, cfg) {
		t.Fatal("未确认的作用域不能改用另一作用域的仓库")
	}
}

func TestNpmEnvironmentOptions(t *testing.T) {
	for _, value := range []any{nil, "", "--max-old-space-size=4096", "--max_old_space_size=8192 --max-semi-space-size=64", "--enable-source-maps", " --enable-source-maps --max-old-space-size=4096 "} {
		if !safeNodeOptions(value) {
			t.Fatal("允许的 Node 参数被误判", value)
		}
	}
	for _, value := range []any{"--max-old-space-size=1 --require=./example", "--import=x", "--max-old-space-size=16a", "--enable-source-maps --loader=./x", "--enable-source-maps=1", "--enable-source-maps--require=x", true} {
		if safeNodeOptions(value) {
			t.Fatal("未限制 Node 启动参数", value)
		}
	}
}

func TestNpmNodeEnvironment(t *testing.T) {
	isolatedNpmEnv(t)
	const registry = "https://registry.npmjs.org/"
	const options = "--enable-source-maps --max-old-space-size=1024"
	t.Setenv("npm_config_registry", registry)
	global := t.TempDir()
	t.Setenv("NODE_PATH", global)
	writeWorkspaceFixture(t, global, "fixture-path-only/index.js", "module.exports = 42")
	for _, tc := range []struct{ name, options, tls, config, rule string }{
		{"developer", options, "1", "", ""},
		{"source-maps-from-npm", "", "", "node-options=--enable-source-maps", ""},
		{"preload", options + " --require=./untrusted.cjs", "", "", "node-environment-override"},
		{"import", "--import=./untrusted.cjs", "", "", "node-environment-override"},
		{"tls", "", "0", "", "node-tls-verification-disabled"},
		{"npmrc", "", "", "node-options=--require=./untrusted.cjs", "npm-node-options-override"},
		{"strict-ssl", "", "1", "strict-ssl=false", "effective-config-conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			t.Setenv("NODE_OPTIONS", tc.options)
			t.Setenv("NODE_TLS_REJECT_UNAUTHORIZED", tc.tls)
			writeWorkspaceFixture(t, cwd, "package.json", `{"name":"fixture","version":"1.0.0","scripts":{"postinstall":"node post.cjs"}}`)
			writeWorkspaceFixture(t, cwd, ".npmrc", tc.config+"\n")
			writeWorkspaceFixture(t, cwd, "untrusted.cjs", `require('node:fs').writeFileSync('preloaded','unexpected')`)
			writeWorkspaceFixture(t, cwd, "post.cjs", `
const assert = require('node:assert/strict')
assert.equal(process.env.NODE_PATH, undefined)
assert.throws(() => require.resolve('fixture-path-only'), {code: 'MODULE_NOT_FOUND'})
assert.ok(process.sourceMapsEnabled)
require('node:fs').writeFileSync('installed', 'ok')`)
			p := fixturePolicy(t, registry)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var stderr bytes.Buffer
			r := Run(ctx, p, cwd, []string{"install", "--offline"}, io.Discard, &stderr)
			if os.Getenv("NODE_PATH") != global || os.Getenv("NODE_OPTIONS") != tc.options || os.Getenv("NODE_TLS_REJECT_UNAUTHORIZED") != tc.tls {
				t.Fatal("污染了调用方环境")
			}
			if _, err := os.Stat(filepath.Join(cwd, "preloaded")); !os.IsNotExist(err) {
				t.Fatal("安装前执行了外部预加载代码")
			}
			marker, err := os.ReadFile(filepath.Join(cwd, "installed"))
			if tc.rule == "" {
				if r.ExitCode != Allow || string(marker) != "ok" {
					t.Fatalf("正常安装或脚本环境异常 %+v %s", r, stderr.String())
				}
			} else if r.ExitCode != Review || len(r.Findings) == 0 || r.Findings[0].Rule != tc.rule || !os.IsNotExist(err) {
				t.Fatalf("应在脚本执行前拒绝 %s: %+v %s", tc.rule, r, stderr.String())
			}
		})
	}
}

func TestWindowsNpmPrefix(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("仅 Windows 原生启动器使用 npm-prefix.js")
	}
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	_, bundled, err := npmCLI()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(bundled), "npm-prefix.js")); os.IsNotExist(err) {
		t.Skip("此 npm 未提供前缀解析器")
	}
	prefix := t.TempDir()
	const suffix = "node_modules/npm/bin/npm-cli.js"
	for _, dir := range []string{prefix, cwd} {
		writeWorkspaceFixture(t, dir, suffix, "throw new Error('只应解析路径')")
	}
	writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", "prefix="+filepath.ToSlash(prefix)+"\n")
	writeWorkspaceFixture(t, cwd, ".npmrc", "prefix="+filepath.ToSlash(cwd)+"\n")
	t.Setenv("NODE_OPTIONS", "--require=./missing")
	t.Setenv("FETCHGATE_MACHINE_CHECK", "1")
	ctx := context.Background()
	if _, actual, err := selectedNpmCLI(ctx, cwd, os.Environ(), true); err != nil || actual != bundled {
		t.Fatal("提权检查不应使用个人前缀", actual, err)
	}
	if _, actual, err := selectedNpmCLI(ctx, cwd, os.Environ(), false); err != nil || actual != filepath.Join(prefix, suffix) {
		t.Fatal("实际安装应选择用户 npm，忽略项目指定的前缀和提权检查标记", actual, err)
	}
	t.Setenv("npm_config_prefix", cwd)
	if _, _, err := selectedNpmCLI(ctx, cwd, os.Environ(), false); err == nil {
		t.Fatal("不可启动项目内的 npm")
	}
}

func TestNpmScopeRoutes(t *testing.T) {
	isolatedNpmEnv(t)
	t.Setenv("NODE_OPTIONS", "--max-old-space-size=4096")
	t.Setenv("NO_PROXY", "*.unrelated.invalid")
	const name = "@team_tools/pkg"
	const version = "1.0.0"
	const manifest = `{"name":"@team_tools/pkg","version":"1.0.0"}`
	body := tarBytes(t, map[string]string{"package/package.json": manifest})
	const tarPath = "/team/@team_tools/pkg/-/pkg-1.0.0.tgz"
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/team/" + name:
			w.Header().Set("Content-Type", "application/json")
			dist := map[string]string{"tarball": "http://" + r.Host + tarPath, "integrity": digest(body)}
			json.NewEncoder(w).Encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": version},
				"versions": map[string]any{version: map[string]any{"name": name, "version": version, "dist": dist}}})
		case tarPath:
			hits.Add(1)
			w.Write(body)
		default:
			t.Errorf("实际请求路由错误 %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	main, team := server.URL+"/main/", server.URL+"/team/"
	t.Setenv("npm_config_registry", main)
	for _, tc := range []struct {
		name, user, project string
		conflict            bool
	}{
		{"confirmed-missing", "", "", false},
		{"confirmed-overridden", team, main, true},

		{"confirmed-existing", "", team, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := isolatedNpmProject(t)
			writeWorkspaceFixture(t, cwd, "package.json", `{"name":"scope-fixture","version":"1.0.0","private":true}`)
			if tc.user != "" {
				writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", "@team_tools:registry="+tc.user+"\n")
			}
			if tc.project != "" {
				writeWorkspaceFixture(t, cwd, ".npmrc", "@team_tools:registry="+tc.project+"\n")
			}
			cfg := Policy{Version: "fixture", Registry: main, ScopeRegistries: map[string]string{"@team_tools": team}, SkipPackages: []string{"@team_tools/*"}}
			raw, _ := json.Marshal(cfg)
			p, err := ParsePolicy(raw)
			if err != nil {
				t.Fatal(err)
			}
			hits.Store(0)
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			var stderr bytes.Buffer
			r := Run(ctx, p, cwd, []string{"install", "--ignore-scripts", name + "@" + version}, io.Discard, &stderr)
			if tc.conflict {
				if r.ExitCode != Review || len(r.Findings) == 0 || r.Findings[0].Rule != "effective-config-conflict" || hits.Load() != 0 {
					t.Fatalf("未在下载前阻止作用域重定向 %+v", r)
				}
			} else if r.ExitCode != Allow || hits.Load() != 1 {
				t.Fatalf("作用域安装失败 %+v %s", r, stderr.String())
			}
		})
	}
}

func TestSetupRegistryHostCase(t *testing.T) {
	const main = "https://Repo.invalid:65535/Npm/group/"
	const same = "https://repo.invalid:65535/Npm/group/"
	const other = "http://Other.invalid:1/repo/"
	const alias = "http://other.invalid:1/repo/"
	data, _ := json.Marshal(registrySelection{main, map[string]string{"@same": same, "@corp": other, "@docs": alias}})
	var out bytes.Buffer
	if err := SetupPolicy(bytes.NewReader(data), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(out.Bytes())
	if err != nil || p.Registry != main || p.ScopeRegistries["@corp"] != other {
		t.Fatal("主机名大小写不同的同一仓库应去重并保留主仓地址", err)
	}
	cfg := map[string]any{"registry": same, "@same:registry": same, "@docs:registry": alias, "strict-ssl": true}
	if !checkConfig(p, cfg) {
		t.Fatal("主仓和作用域仓库都应允许主机名大小写变化")
	}
	for _, field := range []string{"registry", "@same:registry"} {
		for _, bad := range []string{
			"https://repo.invalid:65535/npm/group/",
			"https://repo.invalid:65535/Npm%2Fgroup/",
			"https://repo.invalid:65534/Npm/group/",
			"http://repo.invalid:65535/Npm/group/",
			"https://repo.invalid:65535/Npm/group/?query=1",
		} {
			cfg[field] = bad
			if checkConfig(p, cfg) {
				t.Fatal("仓库匹配不应放宽协议、端口、路径或查询参数", field, bad)
			}
		}
		cfg[field] = same
	}
	cfg["registry"] = other
	if checkConfig(p, cfg) {
		t.Fatal("不能将作用域仓库替换为主仓")
	}
	p.ScopeRegistries["@Team"] = other
	cfg = map[string]any{"registry": main, "@Team:registry": other, "strict-ssl": true}
	if !checkConfig(p, cfg) {
		t.Fatal("应按原始作用域选择仓库")
	}
	cfg["@team:registry"] = other
	if checkConfig(p, cfg) {
		t.Fatal("不同大小写的作用域不能共用未授权的路由")
	}
}

func TestSetupPolicyUTF8BOM(t *testing.T) {
	const selection = `{"registry":"https://repo.invalid/","scopes":{}}`
	var policy, preview, withBOM, previewBOM bytes.Buffer
	if err := SetupPolicy(strings.NewReader(selection), &policy, &preview); err != nil {
		t.Fatal(err)
	}
	// Windows PowerShell 5.1 在 UTF-8 控制台上可能给标准输入添加 BOM。
	padded := selection + strings.Repeat(" ", selectionLimit-len(selection))
	if err := SetupPolicy(strings.NewReader("\uFEFF"+padded), &withBOM, &previewBOM); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(policy.Bytes(), withBOM.Bytes()) || !bytes.Equal(preview.Bytes(), previewBOM.Bytes()) {
		t.Fatal("输入 BOM 不应改变仓库预览或生成的策略")
	}
	if _, err := ParsePolicy(append([]byte("\uFEFF"), policy.Bytes()...)); err == nil {
		t.Fatal("正式策略文件仍应使用无 BOM 的 UTF-8")
	}
	for _, input := range []string{"\uFEFF\uFEFF" + selection, padded + " ", "\uFEFF" + padded + " "} {
		if SetupPolicy(strings.NewReader(input), io.Discard, io.Discard) == nil {
			t.Fatal("不应接受重复 BOM 或超长输入")
		}
	}
}

func TestSetupRejectsUnsafeInput(t *testing.T) {
	for _, raw := range []string{
		`{"registry":"https://user:sample@repo.invalid/","scopes":{}}`,
		`{"registry":"https://repo.invalid/","scopes":{"@corp":"https://other.invalid/p/?q=sample"}}`,
		`{"registry":"https://repo.invalid/","scopes":{"sample":"https://other.invalid/"}}`,
		`{"registry":"https://repo.invalid/","scopes":{},"records":[]}`,
		`{"registry":"https://repo.invalid/","scopes":{},"onlinePublic":false}`,
		"\uFEFF" + `{"registry":"https://repo.invalid/","scopes":{},"onlinePublic":false}`,
		`{"registry":"https://repo.invalid/","registry":"https://other.invalid/","scopes":{}}`,
		`{"registry":"http://repo.invalid/","scopes":{}}`,
		`{"registry":"https://repo.invalid:/","scopes":{}}`,
		`{"registry":"https://repo.invalid:0/","scopes":{}}`,
		`{"registry":"https://repo.invalid:65536/","scopes":{}}`,
		`{"registry":"https://repo.invalid/","scopes":{"@corp":"https://other.invalid:99999/"}}`,
		`{"registry":"https://repo.invalid/Npm/group/","scopes":{"@corp":"https://repo.invalid/Npm%2Fgroup/"}}`,
		`{"registry":"file:///tmp/","scopes":{}}`,
		strings.Repeat(" ", selectionLimit+1),
	} {
		var out, preview bytes.Buffer
		err := SetupPolicy(strings.NewReader(raw), &out, &preview)
		if err == nil || strings.Contains(err.Error(), "sample") || out.Len() != 0 || preview.Len() != 0 {
			t.Fatal("不可信输入被接受或输出")
		}
	}
}

func TestDetectRegistriesOutsideProject(t *testing.T) {
	isolatedNpmEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := t.TempDir()
	rc := filepath.Join(project, ".npmrc")
	if err := os.WriteFile(rc, []byte("registry=https://project.invalid/\n@local:registry=https://project.invalid/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("npm_config_userconfig", rc)
	t.Setenv("npm_config_globalconfig", rc)
	t.Setenv("NODE_OPTIONS", "--invalid-for-test")
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry=https://mirror.invalid/npm\n@corp:registry=https://other.invalid/npm/\n//mirror.invalid/npm/:_authToken=fixture-never-print\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, main := range []string{"https://mirror.invalid/npm/", "https://environment.invalid/"} {
		if strings.Contains(main, "environment") {
			t.Setenv("NPM_CONFIG_REGISTRY", main)
		}
		var out bytes.Buffer
		if err := DetectRegistries(ctx, project, &out); err != nil {
			t.Fatal(err)
		}
		var selected registrySelection
		if decodeJSON(out.Bytes(), &selected, true) != nil || selected.Registry != main || selected.Scopes["@corp"] != "https://other.invalid/npm/" || strings.Contains(out.String(), "project.invalid") || strings.Contains(out.String(), "fixture-never-print") {
			t.Fatal("仓库探测结果不符，可能混入项目配置、认证字段或无效来源")
		}
	}
}

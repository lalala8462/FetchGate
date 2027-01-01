package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHookLiteralBoundary(t *testing.T) {
	cwd, external := t.TempDir(), t.TempDir()
	policy := filepath.Join(external, "trusted policy.json")
	exe := filepath.Join(external, "fetchgate")
	if err := os.WriteFile(policy, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	p := &Policy{}
	shell := "bash"
	if runtime.GOOS == "windows" {
		shell = "pwsh"
	}
	invoke := func(command string) *hookDecision {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": cwd, "tool_input": map[string]any{"command": command, "workdir": cwd, "shell": shell, "timeout_ms": 5000}})
		var out bytes.Buffer
		if err := Hook(p, policy, exe, bytes.NewReader(in), &out, false); err != nil {
			t.Fatal(err)
		}
		var result hookOutput
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Specific
	}
	for _, cmd := range []string{"git clone https://example.invalid/repo", "curl https://host/npm", "pip install npm", "npx --yes eslint", "git status", "rg npm README.md", "echo npm install", "yarn.lock", "fetchgate --help", "pnpm install", "yarn install"} {
		if got := invoke(cmd); got != nil {
			t.Errorf("无关命令被拦截 %q: %+v", cmd, got)
		}
	}
	for _, cmd := range []string{
		"npm view foo", "npm config get registry", "yarn typecheck", "npm run dev", "npm --silent run build", "npm run build -- 'a b'", "npm --workspace web test",
		"npm --prefix app run build", "npm --prefix=app test", "npm -C app run dev", "npm --workspaces run build", "npm --no-color test", "npm --registry=https://example.invalid/ view foo",
		"npm.cmd run-script start", "yarn run release-docs", "yarn dev --port 8000", "yarn build:prod", "yarn test",
		"npm run build && npm test", "cd .. && npm test", "cd missing && npm run build", "cd web && yarn dev", "yarn lint | cat",
		"npm --silent run build > build.log", "yarn dev --port $PORT", "npm test -- --grep '*.test.js'",
		"npm uninstall x", "npm unpublish x", "npm install-test", "npm run upd", "npm --offline run build",
		"npm --offline test", "npm --timing test", "npm --no-timing run dev", "npm --prefer-online run build",
		"npm --color always run build", "npm installTest",
		"npm --if-present run build", "npm --if-present test", "npm --json ls", "npm --json run install",
	} {
		if got := invoke(cmd); got != nil {
			t.Errorf("项目脚本不应触发改写或权限决定 %q: %+v", cmd, got)
		}
	}
	for _, cmd := range []string{
		"npm.cmd ci", "npm --silent ci", "npm --maxsockets 15 install foo", "npm --dry-run ci", "npm --workspaces true install",
		"npm install test", "npm i dev", "npm add -D axios@^1.0.0", "npm install @scope/name@^3 --maxsockets 15", "npm install --ignore-scripts", "fetchgate ci",
		"npm --json ci", "npm --if-present install", "npm --audit=false install", "npm install --audit=false",
	} {
		got := invoke(cmd)
		if got == nil || got.Decision != "allow" || got.Event != "PreToolUse" || string(got.Updated["timeout_ms"]) != "5000" || stringInput(got.Updated, "workdir") != cwd {
			t.Fatalf("未保留原始工具字段 %q: %+v", cmd, got)
		}
		rewritten := stringInput(got.Updated, "command")
		if !strings.Contains(rewritten, "'"+exe+"' '--policy' '"+policy+"' ") || strings.Contains(rewritten, "--ignore-scripts") != strings.Contains(cmd, "--ignore-scripts") || invoke(rewritten) != nil {
			t.Errorf("重复改写或更改安装选项 %q: %s", cmd, rewritten)
		}
	}
	for _, cmd := range []string{"npm upd", "npm upg", "npm udpate", "npm upda", "npm upgrad", "npm ud"} {
		got := invoke(cmd + " sample")
		if got == nil || got.Decision != "allow" || !strings.HasSuffix(stringInput(got.Updated, "command"), "'update' 'sample'") ||
			stringInput(got.Updated, "workdir") != cwd || string(got.Updated["timeout_ms"]) != "5000" {
			t.Errorf("更新短写改写错误 %s: %+v", cmd, got)
		}
	}
	sub := filepath.Join(cwd, "nested folder")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	d := invoke("cd 'nested folder' && npm ci")
	if d == nil || d.Decision != "allow" || !strings.HasPrefix(stringInput(d.Updated, "command"), "cd '"+sub+"' && ") || invoke(stringInput(d.Updated, "command")) != nil {
		t.Fatalf("未保留工作目录 %+v", d)
	}
	trusted := stringInput(invoke("npm ci").Updated, "command")
	for _, cmd := range []string{"fetchgate npm ci", "npm $cmd", "npm --prefix app install", "npm -C app ci", "npm --ignore-scripts false install", "npm --prefix app test && npm ci", "npm ci > out", "npm ci && echo done", "git status && npm i", "npm run build && npm i", "npm ci && npm test", "npm test | npm install", "npm run build > log && npm install", "npm test $(npm add x)", "cd .. && npm ci", "env npm ci", "/usr/bin/npm ci", "node /path/npm-cli.js ci", "npm install $(echo abc)", "npm i @scope/pkg | cat", "yarn; npm install", "npm i 'unterminated", trusted + " && npm ci", strings.Replace(trusted, policy, filepath.Join(cwd, "bad.json"), 1), strings.Replace(trusted, exe, filepath.Join(cwd, "fetchgate"), 1)} {
		if got := invoke(cmd); got == nil || got.Decision != "deny" || got.Updated != nil {
			t.Errorf("未拒绝 %q: %+v", cmd, got)
		}
	}
	off := false
	p.HookRewrite = &off
	if got := invoke("npm ci"); got == nil || got.Decision != "deny" || invoke(trusted) != nil {
		t.Fatal("显式关闭改写未生效")
	}
	p = nil
	if got := invoke("npm install"); got == nil || got.Decision != "deny" || invoke("git status") != nil || invoke("npm run dev") != nil || invoke("yarn build") != nil {
		t.Fatal("策略不可用时应仅拦截受管命令")
	}
}

// 只核对四种操作的等价写法，不能将其他 npm 命令当作依赖安装。
func TestHookOperationAliases(t *testing.T) {
	for _, cmd := range []string{"npm u sample", "npm ad sample"} {
		if args := installation(cmd, "", ""); args == nil || len(args) != 0 {
			t.Errorf("版本相关短写应要求显式命令 %s", cmd)
		}
	}
	for _, cmd := range []string{"npm --offline upd", "npm --timing true update", "npm --no-offline upg"} {
		args := installation(cmd+" sample", "", "")
		if len(args) < 2 || args[0] != "update" || args[len(args)-1] != "sample" {
			t.Errorf("%s 未识别为更新 %v", cmd, args)
		}
	}
	for _, cmd := range []string{"npm install-cl", "npm isntall-clea", "npm --offline ci", "npm cleanInstall", "npm installClean", "npm --color always ci"} {
		if args := installation(cmd, "", ""); len(args) == 0 || args[0] != "ci" {
			t.Errorf("%s 未识别为 ci %v", cmd, args)
		}
	}
	if args := installation("npm --color always install sample", "", ""); strings.Join(args, " ") != "install --color always sample" {
		t.Errorf("前置颜色参数或目标包丢失 %v", args)
	}
}

func TestHookExecCommandFields(t *testing.T) {
	cwd, external := t.TempDir(), t.TempDir()
	policy := filepath.Join(external, "trusted-policy.json")
	exe := filepath.Join(external, "fetchgate")
	if err := os.WriteFile(policy, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(tool, fields string, claude bool) *hookDecision {
		t.Helper()
		root, _ := json.Marshal(cwd)
		raw := fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":%q,"cwd":%s,"tool_input":{%s}}`, tool, root, fields)
		var buf bytes.Buffer
		if err := Hook(&Policy{}, policy, exe, strings.NewReader(raw), &buf, claude); err != nil {
			t.Fatal(err)
		}
		if claude && strings.Contains(buf.String(), "permissionDecision") {
			t.Errorf("Claude 改写不应改变审批 %s", buf.String())
		}
		var response hookOutput
		if err := json.Unmarshal(buf.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response.Specific
	}
	for _, fields := range []string{`"cmd":"git status","command":"npm ci"`, `"cmd":null,"command":"git status"`, `"cmd":"npm ci","cmd":"git status"`, `"cmd":123`, `"cmd":" "`} {
		if d := invoke("exec_command", fields, false); d == nil || d.Decision != "deny" {
			t.Errorf("未拒绝有歧义或无效的命令 %s: %+v", fields, d)
		}
	}
	if d := invoke("Bash", `"cmd":"npm ci"`, false); d == nil || d.Decision != "deny" {
		t.Fatal("Bash 必须使用 command")
	}
	for _, key := range []string{"cmd", "command"} {
		d := invoke("exec_command", fmt.Sprintf(`%q:"npm ci","yield_time_ms":3000`, key), false)
		if d == nil || d.Decision != "allow" || len(d.Updated) != 2 || !strings.HasSuffix(stringInput(d.Updated, key), "'ci'") || string(d.Updated["yield_time_ms"]) != "3000" {
			t.Errorf("未沿用原字段 %q: %+v", key, d)
		}
	}
	for _, tool := range []string{"Bash", "PowerShell"} {
		d := invoke(tool, `"command":"npm add -D axios@^1.2.3","description":"添加依赖"`, true)
		if d == nil || d.Decision != "" || len(d.Updated) != 2 || stringInput(d.Updated, "description") != "添加依赖" {
			t.Fatalf("Claude 字段错误 %+v", d)
		}
		out := stringInput(d.Updated, "command")
		if strings.HasPrefix(out, "& ") != (tool == "PowerShell") || !strings.HasSuffix(out, "'add' '-D' 'axios@^1.2.3'") {
			t.Errorf("终端或参数错误 %q", out)
		}
	}
}

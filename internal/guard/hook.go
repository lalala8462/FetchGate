package guard

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type hookEvent struct {
	Event string                     `json:"hook_event_name"`
	Tool  string                     `json:"tool_name"`
	Cwd   string                     `json:"cwd"`
	Input map[string]json.RawMessage `json:"tool_input"`
}
type hookOutput struct {
	Specific *hookDecision `json:"hookSpecificOutput,omitempty"`
}
type hookDecision struct {
	Event    string                     `json:"hookEventName"`
	Decision string                     `json:"permissionDecision,omitempty"`
	Reason   string                     `json:"permissionDecisionReason,omitempty"`
	Updated  map[string]json.RawMessage `json:"updatedInput,omitempty"`
}

func stringInput(m map[string]json.RawMessage, key string) string {
	var s string
	_ = json.Unmarshal(m[key], &s)
	return s
}

// 只拆一整段裸参数或一整段带引号的参数，不做变量替换、转义或命令展开。
var hookWord = regexp.MustCompile(`^(?:'([^']*)'|"([^"]*)"|([^\s'"(){}\[\]#]+))(?:[ \t]+|$)`)

// 遇到非字面参数时返回已识别的前缀。前缀只可用于识别项目脚本，改写须完整解析。
func literalTokens(s string) ([]string, bool) {
	var out []string
	for s = strings.TrimLeft(s, " \t"); s != ""; {
		word := hookWord.FindStringSubmatch(s)
		if word == nil || strings.ContainsAny(word[0], "$\x60%!*?<>|;&\r\n\x00") {
			return out, false
		}
		out = append(out, word[1]+word[2]+word[3])
		s = s[len(word[0]):]
	}
	return out, len(out) > 0
}

// 只关注直接命令和常见的组合调用，避免把 git、curl、文档或包名里的 npm 当作命令。
var hookInvocation = regexp.MustCompile(`(?i)^\s*` +
	`(?:(?:env|sudo|command|exec|corepack|node(?:\.exe)?|\w+=\S+)\s+)*` +
	`(?:"[^"]*[/\\]|'[^']*[/\\]|[^\s;"'&|]*[/\\]|["'])?` +
	`(?:fetchgate(?:\.exe)?|npm(?:\.(?:cmd|exe|ps1)|-cli\.js)?)(?:$|[\s"';&|<>()])`)

var npmUpper = regexp.MustCompile(`[A-Z]`)

// 与 npm 一样先将驼峰写法还原为连字符，再匹配安装别名。仅用于 Hook。
func npmOperation(name string) string {
	name = npmUpper.ReplaceAllStringFunc(name, func(s string) string { return "-" + strings.ToLower(s) })
	switch name {
	case "add":
		return "add"
	case "i", "in", "ins", "inst", "insta", "instal", "install", "isnt", "isnta", "isntal", "isntall":
		return "install"
	case "ci", "ic", "clean-install", "install-cl", "install-cle", "install-clea", "install-clean",
		"isntall-", "isntall-c", "isntall-cl", "isntall-cle", "isntall-clea", "isntall-clean":
		return "ci"
	case "up", "upd", "upda", "updat", "update", "upg", "upgr", "upgra", "upgrad", "upgrade",
		"ud", "udp", "udpa", "udpat", "udpate":
		return "update"
	}
	return ""
}

func npmCommandIndex(args []string) int {
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			return i
		}
		key, _, assigned := strings.Cut(args[i], "=")
		switch key {
		case "--silent", "-s", "--verbose", "--quiet", "-q":
		case "--no-progress", "--no-fund", "--audit", "--no-audit", "--if-present", "--json", "--ignore-scripts", "--legacy-peer-deps", "--prefer-offline",
			"--offline", "--no-offline", "--timing", "--no-timing", "--prefer-online", "--no-prefer-online", "--no-prefer-offline",
			"--workspaces", "--no-workspaces", "-ws", "--include-workspace-root", "--color", "--no-color", "--dry-run":
			if !assigned && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false" || key == "--color" && args[i+1] == "always") {
				i++
			}
		case "--loglevel", "--workspace", "-w", "--omit", "--include", "--maxsockets", "--prefix", "-C", "--registry", "--userconfig":
			if !assigned {
				i++
				if i >= len(args) || strings.HasPrefix(args[i], "-") {
					return -1
				}
			}
		default:
			return -1
		}
	}
	return -1
}

// 返回 nil 表示无关调用。识别到安装但不能按字面安全改写时返回空列表，要求拆开执行。
func installation(cmd, exe, policy string) []string {
	for _, part := range strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(";&|\r\n(\x60", r) }) {
		if !hookInvocation.MatchString(part) {
			continue
		}
		words, literal := literalTokens(part)
		if len(words) == 0 {
			return []string{}
		}
		manager, args := strings.ToLower(words[0]), words[1:]
		if len(args) > 0 && slices.Contains([]string{"--help", "-h", "--version", "-v"}, args[0]) {
			continue
		}
		switch manager {
		case "npm", "npm.cmd", "npm.exe", "npm.ps1":
			i := npmCommandIndex(args)
			// u 和 ad 仅在 npm 12 中指向安装操作，要求使用明确的命令。
			if i < 0 || args[i] == "u" || args[i] == "ad" {
				return []string{}
			}
			op := npmOperation(args[i])
			if op == "" {
				continue
			}
			args = slices.Concat([]string{op}, args[:i], args[i+1:])
		case "fetchgate", "fetchgate.exe":
		default:
			if words[0] != exe {
				return []string{}
			}
		}
		if !literal || strings.TrimSpace(part) != cmd {
			return []string{}
		}
		if words[0] == exe && len(args) >= 3 && args[0] == "--policy" && args[1] == policy && installArgs(args[2:]) != nil {
			return nil
		}
		return args
	}
	return nil
}

// 只改写安装命令。无关的开发脚本无需校验其目录或终端类型。
func Hook(p *Policy, policy, exe string, r io.Reader, w io.Writer, claude bool) error {
	raw, err := readAtMost(r, 1<<20)
	var event hookEvent
	encode := json.NewEncoder(w).Encode
	deny := func(reason string) error {
		return encode(hookOutput{&hookDecision{Event: "PreToolUse", Decision: "deny", Reason: "[FetchGate] " + reason}})
	}
	if err != nil || decodeJSON(raw, &event, false) != nil || event.Event != "PreToolUse" || event.Input == nil {
		return deny("无法解析工具调用，请检查 Hook 输入。")
	}
	if event.Tool != "Bash" && event.Tool != "exec_command" && !(claude && event.Tool == "PowerShell") {
		return encode(hookOutput{})
	}
	fields, key := event.Input, "command"
	if fields["cmd"] != nil {
		if event.Tool != "exec_command" || fields[key] != nil {
			return deny("命令字段不匹配。")
		}
		key = "cmd"
	}
	original := strings.TrimSpace(stringInput(fields, key))
	if original == "" {
		return deny("缺少待执行命令。")
	}
	// Windows 上的 Codex 用 Bash 事件传递 PowerShell，显式 shell 优先。
	ps, known := event.Tool == "PowerShell" || !claude && runtime.GOOS == "windows", true
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(stringInput(fields, "shell"))), ".exe") {
	case ".":
	case "powershell", "pwsh":
		ps = true
	case "sh", "bash", "zsh":
		ps = false
	default:
		known = false
	}
	cmd, sub := original, ""
	if left, right, ok := strings.Cut(cmd, "&&"); ok {
		if cd, literal := literalTokens(left); literal && len(cd) == 2 && cd[1] != "" && (cd[0] == "cd" || ps && strings.EqualFold(cd[0], "Set-Location")) {
			sub, cmd = cd[1], strings.TrimSpace(right)
		}
	}
	if ps {
		cmd = strings.TrimSpace(strings.TrimPrefix(cmd, "& "))
	}
	args := installation(cmd, exe, policy)
	if args == nil {
		return encode(hookOutput{})
	}
	if p == nil || p.HookRewrite != nil && !*p.HookRewrite {
		return deny("请检查受信策略与 Hook 改写设置。")
	}
	if installArgs(args) == nil || !known || !ps && runtime.GOOS != "windows" && strings.Contains(original, "\\") {
		return deny("请单独执行 npm 安装命令，或显式使用 fetchgate install、add、update、ci。")
	}
	cwd := relativeTo(event.Cwd, stringInput(fields, "workdir"))
	root, err := canonicalRoot(relativeTo(cwd, sub))
	if err != nil || !filepath.IsAbs(cwd) || !pathInside(cwd, root) || !filepath.IsAbs(exe) || !filepath.IsAbs(policy) || !OutsideProject(root, policy) || pathInside(root, exe) {
		return deny("请检查工作目录、受信程序和策略路径。")
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return deny("无法访问工作目录。")
	}
	prefix := ""
	if sub != "" {
		prefix = "cd '" + root + "' && "
	}
	if ps {
		prefix += "& "
	}
	words := append([]string{exe, "--policy", policy}, args...)
	if strings.ContainsAny(root+strings.Join(words, ""), "'‘’\r\n\x00") {
		return deny("请单独使用字面参数。")
	}
	fields[key], _ = json.Marshal(prefix + "'" + strings.Join(words, "' '") + "'")
	result := &hookDecision{Event: "PreToolUse", Updated: fields}
	// Codex 需要 allow 才应用 updatedInput，Claude 继续使用宿主审批。
	if !claude {
		result.Decision = "allow"
	}
	return encode(hookOutput{result})
}

func relativeTo(base, dir string) string {
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(base, dir)
}

// 只接受四个操作。add 使用 npm install 的原生目标包和保存选项。
func installArgs(args []string) []string {
	if len(args) == 0 || !slices.Contains([]string{"install", "add", "update", "ci"}, args[0]) || args[0] == "add" && len(args) < 2 {
		return nil
	}
	// 只拒绝对任务边界的显式修改。包名和选项值由 npm 自己拆分、校验。
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		key, value, assigned := strings.Cut(arg, "=")
		if key == "-C" || strings.Contains(key, ":") {
			return nil
		}
		key = strings.ReplaceAll(strings.ToLower(strings.TrimLeft(key, "-")), "_", "-")
		switch key {
		case "g", "global", "prefix", "location", "cache", "userconfig", "globalconfig", "registry", "proxy", "https-proxy", "noproxy", "no-proxy", "node-options", "script-shell", "allow-git", "allow-remote", "allow-file", "allow-directory", "strict-ssl", "ca", "cafile", "no-ignore-scripts", "policy", "version", "v", "help", "h", "usage", "extension-file":
			return nil
		case "ignore-scripts":
			if assigned && value != "true" || !assigned && i+1 < len(args) && args[i+1] == "false" {
				return nil
			}
		}
	}
	if args[0] == "add" {
		return append([]string{"install"}, args[1:]...)
	}
	return args
}

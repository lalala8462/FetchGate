package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// 旧包名可能含大写字母。只放宽 ASCII 取值，白名单、拒绝规则和仓库作用域仍精确匹配。
var nameRE = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func validName(name string) bool { return len(name) <= 214 && nameRE.MatchString(name) }

func (p Package) Valid() bool {
	return validName(p.Name) && len(p.Version) <= 128 && versionRE.MatchString(p.Version)
}

type DenyRule struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	SHA512  string `json:"sha512,omitempty"`
}
type Policy struct {
	Version         string            `json:"version"`
	Registry        string            `json:"registry"`
	ScopeRegistries map[string]string `json:"scopeRegistries,omitempty"`
	RegistryCAFile  string            `json:"registryCAFile,omitempty"`
	OnlinePublic    bool              `json:"onlinePublic,omitempty"`
	SkipPackages    []string          `json:"skipPackages"`
	DenyRules       []DenyRule        `json:"denyRules,omitempty"`
	HookRewrite     *bool             `json:"hookRewrite,omitempty"`

	rawSHA256 string
	retry     *retryWindow
}

func ReadPolicy(file string) (*Policy, error) {
	b, e := limitedRead(file, 4<<20)
	if e != nil {
		return nil, errors.New("policy unreadable")
	}
	return ParsePolicy(b)
}
func ParsePolicy(b []byte) (*Policy, error) {
	var p Policy
	if decodeJSON(b, &p, true) != nil || p.Version == "" || len(p.Version) > 64 {
		return nil, errors.New("invalid policy")
	}
	p.rawSHA256 = sha256Bytes(b)
	if !p.validRegistries() {
		return nil, errRegistrySelection
	}
	seen := map[string]bool{}
	for _, spec := range p.SkipPackages {
		name := strings.TrimSuffix(spec, "/*")
		valid := validName(name)
		if name != spec {
			valid = validScope(name)
		} else if i := strings.LastIndex(spec, "@"); i > 0 {
			valid = Package{spec[:i], spec[i+1:]}.Valid()
		}
		if !valid || seen[spec] {
			return nil, errors.New("invalid skip package")
		}
		seen[spec] = true
	}
	for _, r := range p.DenyRules {
		k := Package{r.Name, r.Version}
		if r.ID == "" || len(r.ID) > 128 || r.Name == "" && r.SHA512 == "" ||
			(r.Name != "" || r.Version != "") && !k.Valid() || r.SHA512 != "" && !digestRE.MatchString(r.SHA512) {
			return nil, errors.New("invalid deny rule")
		}
	}
	return &p, nil
}

var digestRE = regexp.MustCompile(`^sha512-[a-zA-Z0-9+/]{85}[AQgw]==$`)

var registryHost = regexp.MustCompile("(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

var errRegistrySelection = errors.New("无法确认本机 npm 仓库，请检查主仓库、作用域仓库及地址格式，勿在地址中嵌入凭据")

func registryWithSlash(raw string) string {
	return strings.TrimSuffix(raw, "/") + "/"
}

var allowedPath = regexp.MustCompile(`(?i)^/(?:[a-z0-9@._~+/-]|%2f|%40|%2b)*$`)

func registryURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.String() != raw || u.Scheme != "https" && u.Scheme != "http" ||
		u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || strings.ContainsAny(raw, "?#") ||
		!strings.HasSuffix(raw, "/") || !allowedPath.MatchString(u.EscapedPath()) || strings.Contains(u.Path, "//") ||
		u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") || u.Scheme == "http" && u.Path == "/" {
		return nil
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil
		}
	}
	if net.ParseIP(u.Hostname()) == nil && (len(u.Hostname()) > 253 || !registryHost.MatchString(u.Hostname())) {
		return nil
	}
	return u
}

func (p *Policy) validRegistries() bool {
	for scope := range p.ScopeRegistries {
		if !validScope(scope) {
			return false
		}
	}
	hasTLS := false
	seen := map[string]string{}
	for _, raw := range append([]string{p.Registry}, slices.Collect(maps.Values(p.ScopeRegistries))...) {
		u := registryURL(raw)
		if u == nil {
			return false
		}
		key := u.Scheme + "://" + strings.ToLower(u.Host) + u.Path
		if prev, ok := seen[key]; ok && prev != u.EscapedPath() {
			return false
		}
		seen[key] = u.EscapedPath()
		hasTLS = hasTLS || u.Scheme == "https"
	}
	return p.RegistryCAFile == "" || hasTLS
}

func validScope(scope string) bool {
	return strings.HasPrefix(scope, "@") && validName(scope+"/x")
}

// 仓库主机不区分大小写，路径及其转义必须完全一致。
func matchesRegistry(value any, trusted string) bool {
	raw, _ := value.(string)
	a, b := registryURL(registryWithSlash(raw)), registryURL(trusted)
	return a != nil && b != nil && a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host) && a.EscapedPath() == b.EscapedPath()
}

func checkConfig(p *Policy, config map[string]any) bool {
	if !matchesRegistry(config["registry"], p.Registry) || config["strict-ssl"] != true || !safeNodeOptions(config["node-options"]) {
		return false
	}
	for key, raw := range config {
		scope, field, scoped := strings.Cut(key, ":")
		if scoped && (field != "registry" || !validScope(scope) || !matchesRegistry(raw, cmp.Or(p.ScopeRegistries[scope], p.Registry))) {
			return false
		}
	}
	return true
}

// 两个平台只交换已筛选的仓库地址，绝不把 npm 的完整配置交给安装脚本。
type registrySelection struct {
	Registry string            `json:"registry"`
	Scopes   map[string]string `json:"scopes"`
}

const selectionLimit = 16 << 10

func (s registrySelection) policy() *Policy {
	return &Policy{Version: "local-v4", Registry: s.Registry, ScopeRegistries: s.Scopes, OnlinePublic: true, SkipPackages: []string{}}
}

// 使用全局模式跳过项目配置。临时目录、离线参数和独立缓存只用于本次探测。
func DetectRegistries(ctx context.Context, cwd string, out io.Writer) error {
	dir, err := os.MkdirTemp("", "fetchgate-setup-")
	if err != nil {
		return errRegistrySelection
	}
	defer os.RemoveAll(dir)
	var env []string
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		key = strings.ToLower(key)
		if key == "node_options" || key == "node_path" || (strings.HasPrefix(key, "npm_config_") && key != "npm_config_registry") {
			continue
		}
		env = append(env, item)
	}
	node, cli, err := selectedNpmCLI(ctx, cwd, env, true)
	if err != nil {
		return errRegistrySelection
	}
	cmd := exec.CommandContext(ctx, node, cli, "config", "list", "--json", "--global", "--offline", "--ignore-scripts", "--no-update-notifier", "--logs-max=0", "--cache="+dir)
	cmd.Dir, cmd.Env = dir, env
	var m map[string]any
	raw, err := cmd.Output()
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &m) != nil {
		return errRegistrySelection
	}
	registry, _ := m["registry"].(string)
	s := registrySelection{Registry: registryWithSlash(registry), Scopes: map[string]string{}}
	for key, value := range m {
		if scope, ok := strings.CutSuffix(key, ":registry"); ok {
			address, _ := value.(string)
			s.Scopes[scope] = registryWithSlash(address)
		}
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > selectionLimit-2 || !s.policy().validRegistries() {
		return errRegistrySelection
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}

// 提权边界只接收候选地址，再次校验后重建固定字段，不能由调用方提供额外授权。
func SetupPolicy(input io.Reader, out, preview io.Writer) error {
	var s registrySelection
	// Windows PowerShell 5.1 可能给标准输入写入 UTF-8 BOM，标记不计入候选数据限额。
	const bom = "\uFEFF"
	b, err := readAtMost(input, int64(selectionLimit+len(bom)))
	b = bytes.TrimPrefix(b, []byte(bom))
	if err != nil || len(b) > selectionLimit || decodeJSON(b, &s, true) != nil || s.Scopes == nil {
		return errRegistrySelection
	}
	policy := s.policy()
	if !policy.validRegistries() {
		return errRegistrySelection
	}
	fmt.Fprintln(preview, "npm 主仓库", s.Registry)
	for _, scope := range slices.Sorted(maps.Keys(s.Scopes)) {
		fmt.Fprintln(preview, "作用域", scope, s.Scopes[scope])
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(policy)
}

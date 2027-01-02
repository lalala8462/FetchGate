package guard

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const npmEntry = "node_modules/npm/bin/npm-cli.js"

// 安装器只核对本机 npm 的版本，不执行项目代码。
func InstalledNpmVersion(ctx context.Context, cwd string) (string, error) {
	_, cli, err := selectedNpmCLI(ctx, cwd, os.Environ(), true)
	if err != nil {
		return "", errors.New("installed-npm-not-resolved")
	}
	raw, err := limitedRead(filepath.Join(filepath.Dir(cli), "..", "package.json"), 1<<20)
	var pkg Package
	if err != nil || decodeJSON(raw, &pkg, false) != nil || pkg.Name != "npm" || !versionRE.MatchString(pkg.Version) {
		return "", errors.New("npm-version-not-validated")
	}
	return pkg.Version, nil
}

// 只放行源码映射和纯数字堆内存配置，不能在检测器之前加载外部代码。
var nodeOptions = regexp.MustCompile(`^\s*(?:(?:--enable-source-maps|--max[-_](?:old|semi)[-_]space[-_]size=[1-9][0-9]{0,8})(?:\s+|$))*$`)

func safeNodeOptions(raw any) bool {
	options, ok := raw.(string)
	return raw == nil || ok && nodeOptions.MatchString(options)
}

// Windows 的 npm.cmd、npm.ps1 先由 npm-prefix.js 解析用户安装前缀。
// 只调用与 Node 捆绑的解析器，不调用 PATH 上的脚本或项目提供的程序。
func selectedNpmCLI(ctx context.Context, cwd string, env []string, inspecting bool) (string, string, error) {
	node, cli, err := npmCLI()
	invalid := errors.New("native npm prefix unavailable")
	root, e := canonicalRoot(cwd)
	if err != nil || e != nil || pathInside(root, node) || pathInside(root, cli) {
		return "", "", invalid
	}
	if runtime.GOOS != "windows" || inspecting && os.Getenv("FETCHGATE_MACHINE_CHECK") == "1" {
		return node, cli, nil
	}
	helper, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(cli), "npm-prefix.js"))
	if os.IsNotExist(err) {
		return node, cli, nil
	}
	if err != nil || pathInside(root, helper) || !pathInside(filepath.Dir(cli), helper) {
		return "", "", invalid
	}
	var clean []string
	for _, item := range env {
		key, value, _ := strings.Cut(item, "=")
		switch strings.ToLower(key) {
		case "node_options", "node_path", "npm_config_global":
			continue
		case "npm_config_userconfig", "npm_config_globalconfig":
			// 配置路径可以由构建任务指定，但项目配置不能选择要运行的 npm。
			if file, e := filepath.EvalSymlinks(value); !filepath.IsAbs(value) || e == nil && pathInside(root, file) {
				continue
			}
		}
		clean = append(clean, item)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, helper)
	cmd.Dir = filepath.Dir(node)
	cmd.Env = append(clean, "npm_config_global=true")
	output, err := cmd.Output()
	prefix := strings.TrimRight(string(output), "\r\n")
	if err != nil || !filepath.IsAbs(prefix) || strings.ContainsAny(prefix, "\x00\r\n") {
		return "", "", invalid
	}
	choice := filepath.Join(prefix, npmEntry)
	actual, err := filepath.EvalSymlinks(choice)
	if os.IsNotExist(err) {
		return node, cli, nil
	}
	if err != nil || pathInside(root, actual) {
		return "", "", invalid
	}
	return node, actual, nil
}

// 只解析 Node 和 npm 的实际入口，不运行 PATH 上的 shell 包装脚本。
func npmCLI() (string, string, error) {
	name := "node"
	if runtime.GOOS == "windows" {
		name = "node.exe"
	}
	bin, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(bin) {
		return "", "", exec.ErrNotFound
	}
	node, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return "", "", err
	}
	cli, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(node), npmEntry))
	if os.IsNotExist(err) {
		if npm, e := exec.LookPath("npm"); e == nil && filepath.IsAbs(npm) {
			cli, err = filepath.EvalSymlinks(npm)
		}
	}
	if err != nil || filepath.Base(cli) != "npm-cli.js" {
		return "", "", exec.ErrNotFound
	}
	return node, cli, nil
}

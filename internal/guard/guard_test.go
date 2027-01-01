package guard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func digest(b []byte) string {
	h := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(h[:])
}
func tarBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for n, v := range entries {
		if e := w.WriteHeader(&tar.Header{Name: n, Mode: 0644, Size: int64(len(v))}); e != nil {
			t.Fatal(e)
		}
		if _, e := io.WriteString(w, v); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if e := g.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func fixturePolicy(t *testing.T, registry string, skip ...string) *Policy {
	t.Helper()
	return fixturePolicyWithRules(t, registry, nil, skip...)
}

func fixturePolicyWithRules(t *testing.T, registry string, rules []DenyRule, skip ...string) *Policy {
	t.Helper()
	b, e := json.Marshal(Policy{Version: "fixture", Registry: registry, SkipPackages: skip, DenyRules: rules})
	if e != nil {
		t.Fatal(e)
	}
	p, e := ParsePolicy(b)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestPolicyDenyWins(t *testing.T) {
	k := Package{"@fixture/tool", "1.0.0"}
	const registry = "https://repo.example.invalid/"
	sri := digest([]byte("synthetic"))
	rule := DenyRule{ID: "operator-block", Name: k.Name, Version: k.Version}
	p := fixturePolicyWithRules(t, registry, []DenyRule{rule}, k.Name)
	g := NewGate(p)
	defer g.Close()
	checkPackages(t, g, []Package{{k.Name, "1.0.1"}})
	if len(g.findings) != 0 {
		t.Fatal(g.findings)
	}
	checkPackages(t, g, []Package{k})
	f := g.findings[0]
	if f.ExitCode != Deny || f.Rule != "operator-deny-coordinate" || len(f.Evidence) != 1 || f.Evidence[0] != rule.ID || f.Component != "npm:<redacted>" {
		t.Fatal(f)
	}
	if ExitCode([]Finding{finding(Review, "unknown", ""), finding(Fault, "broken", ""), f}, 0) != Deny {
		t.Fatal("denial not prioritized")
	}
	byDigest := NewGate(fixturePolicyWithRules(t, registry, []DenyRule{{ID: "operator-digest", SHA512: sri}}, k.Name))
	defer byDigest.Close()
	checkPlan(t, byDigest, []planNode{{Package: k, Integrity: sri}})
	if f := byDigest.findings[0]; f.ExitCode != Deny || f.Rule != "operator-deny-digest" {
		t.Fatal(f)
	}
}

func TestWorkspaceCoordinateDeny(t *testing.T) {
	w := Package{"fixture-workspace", "1.0.0"}
	for _, deny := range []bool{false, true} {
		var rules []DenyRule
		if deny {
			rules = []DenyRule{{ID: "workspace-rule", Name: w.Name, Version: w.Version}}
		}
		g := NewGate(fixturePolicyWithRules(t, "https://mirror.example.invalid/", rules))
		g.Policy.OnlinePublic = true
		checkPlan(t, g, []planNode{{Package: w, Workspace: true}})
		r := g.report(0)
		g.Close()
		if r.Metrics.PublicEvidenceRequests != 0 || !deny && r.ExitCode != Allow ||
			deny && (r.ExitCode != Deny || len(r.Findings) != 1 || r.Findings[0].Rule != "operator-deny-coordinate") {
			t.Fatal(r)
		}
	}
}

func TestPrivacyAndEvidence(t *testing.T) {
	k := Package{"@fixture/private", "1.0.0"}
	p := fixturePolicy(t, "http://repo.example.invalid/repository/npm/", k.Name)
	g := NewGate(p)
	defer g.Close()
	checkPackages(t, g, []Package{k, {"@fixture/unknown", "1.0.0"}})
	if len(g.findings) != 1 || g.findings[0].Rule != "public-query-not-enabled" || g.findings[0].Component != "npm:<redacted>" || g.intel.calls.Load() != 0 {
		t.Fatal(g.findings)
	}
}
func TestArchive(t *testing.T) {
	k := Package{"fixture", "1.0.0"}
	good := tarBytes(t, map[string]string{"package/package.json": `{"name":"fixture","version":"1.0.0"}`, "package/index.js": "// harmless"})
	if _, rule := inspectArchive(t, good, k, digest(good), MaxEntries, MaxExpanded); rule != "" {
		t.Fatal(rule)
	}
	if _, rule := inspectArchive(t, good, k, digest([]byte("different")), MaxEntries, MaxExpanded); rule != "digest-mismatch" {
		t.Fatal(rule)
	}
	for _, bad := range []map[string]string{{"package/package.json": `{"name":"other","version":"1.0.0"}`}, {"package/../escape": "no", "package/package.json": `{"name":"fixture","version":"1.0.0"}`}} {
		b := tarBytes(t, bad)
		if _, rule := inspectArchive(t, b, k, digest(b), MaxEntries, MaxExpanded); rule == "" {
			t.Fatal("unsafe archive passed")
		}
	}
}

// 走真实 npm 的 ci，验证包体只发往策略登记的仓库，重定向不会携带凭据跨包或跨站。
func fetchFixture(t *testing.T, registry string, body []byte) Report {
	t.Helper()
	isolatedNpmEnv(t)
	cwd := isolatedNpmProject(t)
	t.Setenv("npm_config_registry", registry)
	writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", strings.TrimPrefix(registry, "http:")+":_authToken=synthetic\n")
	writeWorkspaceFixture(t, cwd, "package.json", `{"name":"app","version":"1.0.0","dependencies":{"fixture":"1.0.0"}}`)
	writeWorkspaceFixture(t, cwd, "package-lock.json", fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"fixture":"1.0.0"}},"node_modules/fixture":{"version":"1.0.0","resolved":"%sfixture/-/fixture-1.0.0.tgz","integrity":"%s"}}}`, registry, digest(body)))
	p := fixturePolicy(t, registry)
	p.OnlinePublic = true
	r, _ := runNpmFixture(t, p, cwd, []string{"ci", "--ignore-scripts"}, Package{})
	return r
}

func TestTarballDelivery(t *testing.T) {
	raw := tarBytes(t, map[string]string{
		"fixture/package.json":                   `{"name":"fixture","version":"1.0.0"}`,
		"fixture/./test/node_modules/example.js": "fixture",
	})
	raw = append(raw, 0, 0)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(raw) }))
	defer up.Close()
	for range 2 {
		r := fetchFixture(t, up.URL+"/repo/", raw)
		if r.ExitCode != Allow || r.Metrics.VerifiedDeliveries != 1 || r.Metrics.VerifiedBytes != uint64(len(raw)) || r.Metrics.BlockedRequests != 0 || len(r.Findings) != 0 || r.Metrics.OSVPackagesQueried != 1 {
			t.Fatal(r)
		}
	}
}

func TestTarballFileCase(t *testing.T) {
	raw := tarBytes(t, map[string]string{"package/package.json": archiveManifest, "package/data/A": "one", "package/data/a": "two"})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(raw) }))
	defer up.Close()
	root := t.TempDir()
	writeWorkspaceFixture(t, root, "file", "sensitivity")
	_, err := os.Stat(filepath.Join(root, "FILE"))
	r := fetchFixture(t, up.URL+"/repo/", raw)
	if runtime.GOOS == "linux" && os.IsNotExist(err) {
		if r.ExitCode != Allow || r.Metrics.VerifiedDeliveries != 1 {
			t.Fatal("区分大小写的卷应允许两个不同的文件", r)
		}
	} else if r.ExitCode != Deny || r.Findings[0].Rule != "unsafe-archive-path" {
		t.Fatal("不能允许大小写冲突", r)
	}
}

func TestNoRedirectOrCredentialLeak(t *testing.T) {
	var received atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1) }))
	defer outside.Close()
	for _, location := range []string{outside.URL + "/other", "/repo/mirror/fixture.tgz"} {
		var hit atomic.Int32
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit.Add(1)
			if r.URL.Path != "/repo/fixture/-/fixture-1.0.0.tgz" || r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Cookie") != "" {
				t.Error("credential scope violated")
			}
			http.Redirect(w, r, location, 302)
		}))
		r := fetchFixture(t, up.URL+"/repo/", []byte("fixture"))
		up.Close()
		if r.ExitCode != Review || hit.Load() != 1 || received.Load() != 0 {
			t.Fatal(r, hit.Load(), received.Load())
		}
	}
}

func TestUnsupportedSourcesAndCommands(t *testing.T) {
	isolatedNpmEnv(t)
	for _, tc := range []struct{ file, contents, rule string }{
		{"package.json", `{"devDependencies":{"tool":"file:../tool"}}`, "manifest-source-unsupported"},
		{"packages/lib/package.json", `{"name":"lib","dependencies":{"tool":"file:../tool"}}`, "workspace-source-unsupported"},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/lib":{"resolved":"file:../lib"}}}`, "lock-source-unsupported"},
	} {
		cwd := isolatedNpmProject(t)
		writeWorkspaceFixture(t, cwd, "package.json", `{"name":"app","workspaces":["packages/*"]}`)
		writeWorkspaceFixture(t, cwd, tc.file, tc.contents)
		p := fixturePolicy(t, "http://127.0.0.1:1/repo/")
		t.Setenv("npm_config_registry", p.Registry)
		r, queries := runNpmFixture(t, p, cwd, []string{"install", "--omit=dev", "--workspaces=false"}, Package{})
		if r.ExitCode != Review || len(r.Findings) != 1 || r.Findings[0].Rule != tc.rule || len(queries) != 0 || r.Metrics.RegistryRequests != 0 {
			t.Fatal(tc.file, r)
		}
	}
	for _, spec := range []string{"git+https://example.invalid/x", "file:../x", "owner/repo", "https://example.invalid/x.tgz", "workspace:*", "../x"} {
		dir := isolatedNpmProject(t)
		p := fixturePolicy(t, "https://repo.example.invalid/npm/")
		t.Setenv("npm_config_registry", p.Registry)
		writeWorkspaceFixture(t, dir, "package.json", `{"name":"app","dependencies":{"fixture":"`+spec+`"}}`)
		r := Run(context.Background(), p, dir, []string{"install", "--ignore-scripts", "--offline"}, io.Discard, io.Discard)
		if r.ExitCode != Review || r.Findings[0].Rule != "manifest-source-unsupported" || r.Metrics.RegistryRequests != 0 {
			t.Fatal(spec, r)
		}
	}
	for _, cmd := range []string{"npm ci --registry=http://example.invalid", "npm exec --yes -- tool", "npx --yes tool", "bash npm ci"} {
		if installArgs(strings.Fields(cmd)) != nil {
			t.Fatal(cmd)
		}
	}
}

func TestRemovedPolicyDoesNotDowngrade(t *testing.T) {
	for _, old := range []string{`"mode":"jenkins"`, `"privatePackages":["@corp/*"]`, `"records":[]`, `"publicCoordinates":[]`, `"autoCheckRegistryPackages":true`, `"strictWrappers":true`, `"trustedProjects":[]`, `"ciStage":{}`} {
		if _, err := ParsePolicy([]byte(`{"version":"old","registry":"https://registry.npmjs.org/",` + old + "}")); err == nil {
			t.Fatal(old)
		}
	}
}

func TestPolicyInvalid(t *testing.T) {
	for _, s := range []string{`{"version":"test","registry":"http://repo.example.invalid/"}`, `{"version":"test","registry":"http://repo.example.invalid/repo/","skip":true}`} {
		if _, e := ParsePolicy([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}

}

package guard

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestLockRiskPaths(t *testing.T) {
	p := publicPolicy(t)
	nodes := []planNode{
		{Package: Package{"direct", "1.0.0"}},
		{Package: Package{"private-workspace", "1.0.0"}, Workspace: true},
		{Package: Package{"@company/hidden", "1.0.0"}, Parent: 2},
		{Package: Package{"leaf", "1.0.0"}, Parent: 3},
	}
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			var batch struct{ Queries []osvQuery }
			if json.Unmarshal(body, &batch) != nil || len(batch.Queries) != 2 || batch.Queries[0].Package.Name != "direct" || batch.Queries[1].Package.Name != "leaf" {
				t.Error("工作区和白名单包不得外查")
				return 400, "{}"
			}
			return 200, `{"results":[{"vulns":[{"id":"GHSA-fixture","modified":"2025-01-01T00:00:00Z"}]},{"vulns":[{"id":"MAL-fixture","modified":"2025-01-01T00:00:00Z"}]}]}`
		}
		if strings.HasSuffix(r.URL.Path, "/GHSA-fixture") {
			return 200, `{"id":"GHSA-fixture","modified":"2025-01-01T00:00:00Z","database_specific":{"severity":"LOW"},"affected":[{"package":{"ecosystem":"npm","name":"direct"},"versions":["1.0.0"]}]}`
		}
		return 200, `{"id":"MAL-fixture","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"leaf"},"versions":["1.0.0"]}]}`
	})
	checkPlan(t, g, nodes)
	findings := g.findings
	if len(findings) != 2 || ExitCode(findings, 0) != Deny {
		t.Fatal(findings)
	}
	for _, f := range findings {
		var want []string
		switch f.Rule {
		case "osv-low-or-moderate":
			want = []string{"npm:direct@1.0.0"}
		case "osv-malicious":
			want = []string{"npm:<redacted>", "npm:<redacted>", "npm:leaf@1.0.0"}
		default:
			t.Fatal(f)
		}
		if !slices.Equal(f.Path, want) {
			t.Errorf("风险链不符 %v，预期 %v", f, want)
		}
	}

	// 任一来源未绑定时都不能把锁中声称的坐标标记为可外查。
	other := NewGate(p)
	defer other.Close()
	other.intel.client.Transport = responseFunc(func(*http.Request) (int, string) { t.Error("无效锁不应外查"); return 403, "" })
	nodes[3].Resolved = "https://unknown.invalid/leaf.tgz"
	checkPlan(t, other, nodes)
	if ExitCode(other.findings, 0) != Review || other.intel.calls.Load() != 0 {
		t.Fatal(other.findings)
	}
}

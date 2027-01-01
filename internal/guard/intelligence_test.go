package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

type responseFunc func(*http.Request) (int, string)

func (f responseFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil
}
func TestPublicIntelligence(t *testing.T) {
	k := Package{"@fixture/public", "1.2.3"}
	const ref = `{"id":"MAL-EXAMPLE-1","modified":"2025-01-01T00:00:00Z"}`
	const detail = `{"id":"MAL-EXAMPLE-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"@fixture/public"},"versions":["1.2.3"]}]}`
	const hit = `{"results":[{"vulns":[` + ref + `]}]}`
	for _, tc := range []struct {
		name, batch, details, rule string
		status, requests           int
	}{
		{"clean", `{"results":[{}]}`, "", "osv-checked", 200, 1},
		{"null-result", `{"results":[null]}`, "", "osv-evidence-incomplete", 200, 1},
		{"bad-response", "{}", "", "osv-evidence-incomplete", 200, 1},
		{"redirect", "{}", "", "osv-evidence-incomplete", 302, 1},
		{"retry-later", "{}", "", "osv-network-unavailable", 429, 2},
		{"bad-details", hit, "{}", "osv-evidence-incomplete", 200, 2},
		{"withdrawn", hit, strings.TrimSuffix(detail, "}") + `,"withdrawn":"2025-01-01T00:00:00Z"}`, "osv-checked", 200, 2},
		{"malware-second-page", `{"results":[{"next_page_token":"page2"}]}`, detail, "osv-malicious", 200, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intel := newIntelligence()
			intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
				if r.URL.Scheme != "https" || r.URL.Host != "api.osv.dev" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("外查协议、地址或身份信息异常")
					return 400, ""
				}
				if r.Method == "GET" && r.URL.Path == "/v1/vulns/MAL-EXAMPLE-1" {
					return 200, tc.details
				}
				var req struct{ Queries []osvQuery }
				if r.Method != "POST" || r.URL.Path != "/v1/querybatch" || json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Queries) != 1 ||
					req.Queries[0].Package.Name != k.Name || req.Queries[0].Package.Ecosystem != "npm" || req.Queries[0].Version != k.Version {
					t.Error("OSV 查询目标错误")
					return 400, ""
				}
				if req.Queries[0].Page == "page2" {
					return 200, hit
				}
				return tc.status, tc.batch
			})
			r := runQueries(t, intel, []Package{k})[0]
			if r.Rule != tc.rule || intel.calls.Load() != uint64(tc.requests) {
				t.Fatal(r, intel.calls.Load())
			}
		})
	}
}

func TestOSVBodyTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		calls      uint64
	}{
		{"恢复", "osv-checked", 2},
		{"初次批查", "osv-query-timeout", 2},
		{"分页", incomplete, 3},
		{"详情", incomplete, 3},
		{"损坏正文", incomplete, 1},
		{"超限正文", incomplete, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newIntelligence()
			defer i.client.CloseIdleConnections()
			i.client.Transport = testTransport(func(req *http.Request) (*http.Response, error) {
				var body io.Reader = iotest.ErrReader(context.DeadlineExceeded)
				switch {
				case tc.name == "恢复" && i.calls.Load() == 2:
					body = strings.NewReader(`{"results":[{}]}`)
				case tc.name == "分页" && i.calls.Load() == 1:
					body = strings.NewReader(`{"results":[{"next_page_token":"next"}]}`)
				case tc.name == "详情" && req.Method == "POST":
					body = strings.NewReader(`{"results":[{"vulns":[{"id":"MAL-EXAMPLE","modified":"2025-01-01T00:00:00Z"}]}]}`)
				case tc.name == "损坏正文":
					body = iotest.ErrReader(io.ErrUnexpectedEOF)
				case tc.name == "超限正文":
					body = strings.NewReader(`{"results":[{}]}` + strings.Repeat(" ", 4<<20))
				}
				return &http.Response{Request: req, StatusCode: 200, Body: io.NopCloser(body)}, nil
			})
			f := runQueries(t, i, []Package{{"demo", "1.0.0"}})[0]
			if f.Rule != tc.rule || i.calls.Load() != tc.calls {
				t.Fatal(f, i.calls.Load())
			}
		})
	}
}

func TestConfirmedAdvisoriesPreserved(t *testing.T) {
	const modified = "2025-01-01T00:00:00Z"
	for _, tc := range []struct {
		name, rule string
		ids        []string
	}{
		{"只拿到部分公告", "osv-evidence-incomplete", []string{"GHSA-high", "GHSA-bad"}},
		{"恶意公告优先", "osv-malicious", []string{"MAL-1", "MAL-2", "GHSA-high", "GHSA-bad"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := newIntelligence()
			i.client.Transport = responseFunc(func(r *http.Request) (int, string) {
				if r.Method == "POST" {
					var refs []osvReference
					for _, id := range tc.ids {
						refs = append(refs, osvReference{ID: id, Modified: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)})
					}
					payload, _ := json.Marshal(map[string]any{"results": []any{map[string]any{"vulns": refs}}})
					return 200, string(payload)
				}
				id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
				if id == "GHSA-bad" {
					return 404, "{}"
				}
				return 200, `{"id":"` + id + `","modified":"` + modified + `","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"demo","ecosystem":"npm"},"versions":["1.0.0"]}]}`
			})
			f := runQueries(t, i, []Package{{"demo", "1.0.0"}})[0]
			ids := append(f.Evidence, f.AdditionalAdvisories...)
			if f.Rule != tc.rule || !f.Failed() || !slices.Equal(ids, tc.ids[:len(tc.ids)-1]) || f.AdvisorySeverities["GHSA-high"] != "high" {
				t.Fatal(f)
			}
		})
	}
}

func TestIntelligencePrivacyAndGate(t *testing.T) {
	public := Package{"fixture-public", "1.0.0"}
	private := Package{"@fixture/private", "1.0.0"}
	body := tarBytes(t, map[string]string{"package/package.json": "{\"name\":\"fixture-public\",\"version\":\"1.0.0\"}"})
	hits := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write(body) }))
	defer up.Close()
	denied := Package{"fixture-denied", "1.0.0"}
	rule := DenyRule{ID: "block", Name: denied.Name, Version: denied.Version}
	p := fixturePolicyWithRules(t, up.URL+"/repo/", []DenyRule{rule}, "@fixture/*")
	p.OnlinePublic = true
	g := NewGate(p)
	defer g.Close()
	intelHits := 0
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		intelHits++
		if r.URL.Host == "api.osv.dev" {
			modified := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
			if r.Method == "POST" {
				return 200, "{\"results\":[{\"vulns\":[{\"id\":\"MAL-EXAMPLE-2\",\"modified\":\"" + modified + "\"}]}]}"
			}
			return 200, "{\"id\":\"MAL-EXAMPLE-2\",\"modified\":\"" + modified + "\",\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"fixture-public\"},\"versions\":[\"1.0.0\"]}]}"
		}
		t.Fatal("malicious must short circuit")
		return 500, ""
	})
	checkPackages(t, g, []Package{private, {"@fixture/unknown", "1.0.0"}})
	if intelHits != 0 || len(g.findings) != 0 {
		t.Fatal("private or unknown sent externally")
	}
	checkPlan(t, g, []planNode{{Package: public, Resolved: up.URL + "/repo/fixture-public/-/fixture-public-1.0.0.tgz", Integrity: digest(body)}})
	if hits != 0 || intelHits != 2 || ExitCode(g.findings, 0) != Deny {
		t.Fatal(hits, intelHits, g.findings)
	}
}

func TestRegistryLookupScope(t *testing.T) {
	p := publicPolicy(t)
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(*http.Request) (int, string) { t.Error("越权外查"); return 403, "{}" })
	u, _ := url.Parse("https://unapproved.example.invalid/")
	checkPlan(t, g, []planNode{{Package: Package{"fixture", "1.0.0"}, Resolved: u.String() + "fixture/-/fixture-1.0.0.tgz", Integrity: digest([]byte("fixture"))}})
	if ExitCode(g.findings, 0) != Review || g.intel.calls.Load() != 0 {
		t.Fatal(g.findings)
	}
}

// 以实际外发请求验证作用域、名称和版本的边界，不重复实现匹配逻辑。
func assertPublicBatch(t *testing.T, p *Policy, all, want []Package) {
	t.Helper()
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		var batch struct{ Queries []osvQuery }
		if json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch.Queries) != len(want) {
			t.Error("外查包数量不符")
			return 400, ""
		}
		for i, q := range batch.Queries {
			if q.Package.Name != want[i].Name || q.Version != want[i].Version || q.Package.Ecosystem != "npm" {
				t.Error("外查包或版本不符", q)
			}
		}
		data, _ := json.Marshal(map[string]any{"results": make([]struct{}, len(want))})
		return 200, string(data)
	})
	checkPackages(t, g, all)
	if g.intel.calls.Load() != 1 || len(g.findings) != 0 {
		t.Fatal("不应跳过相邻版本和作用域", g.findings)
	}
}

func TestSkipPackages(t *testing.T) {
	const registry = "https://mirror.example.invalid/npm/"
	var config = Policy{Version: "test", Registry: registry, OnlinePublic: true,
		SkipPackages: []string{"@corp/*", "helper", "one@1.2.3", "@other/cli@2.0.0-beta.1", "MixedName@1.0.0", "@Team/*"},
	}
	raw, _ := json.Marshal(config)
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(*http.Request) (int, string) { t.Error("白名单包不应外查"); return 400, "" })
	allowed := []Package{{"@corp/a", "3.0.0"}, {"helper", "1.2.4"}, {"one", "1.2.3"}, {"@other/cli", "2.0.0-beta.1"}}
	allowed = append(allowed, Package{"MixedName", "1.0.0"}, Package{"@Team/Widget", "2.0.0"})
	checkPackages(t, g, allowed)
	if g.intel.calls.Load() != 0 || len(g.findings) != 0 {
		t.Fatal("不应发送白名单包")
	}
	public := []Package{{"@corp-a/a", "3.0.0"}, {"helper-tools", "1.2.4"}, {"one", "1.2.4"}, {"@other/cli", "2.0.0"}, {"@other/old", "3.2.0"}}
	public = append(public, Package{"mixedname", "1.0.0"}, Package{"MixedName", "1.0.1"}, Package{"@team/Widget", "2.0.0"})
	assertPublicBatch(t, p, append(allowed, public...), public)
	for _, invalid := range [][]string{{"*"}, {"@*/*"}, {"@corp*"}, {"@corp/a/*"}, {"@corp/*@1.2.3"}, {"one@"}, {"one@^1.0.0"},
		{"one@latest"}, {"@corp/foo@1.2"}, {"one", "one"}, {""}} {
		config.SkipPackages = invalid
		b, _ := json.Marshal(config)
		if _, err := ParsePolicy(b); err == nil {
			t.Fatal("接受了无效白名单", invalid)
		}
	}
}

func TestMirrorLockPrivacy(t *testing.T) {
	const mirror = "https://mirror.example.invalid/npm/"
	const secondary = "https://secondary.example.invalid/repository/npm/"
	pub := Package{"fixture-shared", "1.0.0"}
	priv := Package{"@team/widget", "2.0.0"}
	privateDigest := digest([]byte("private-content"))
	config := Policy{Version: "test", Registry: secondary, ScopeRegistries: map[string]string{"@team": mirror}, OnlinePublic: true, SkipPackages: []string{"@team/*", "@internal/*"}}
	raw, _ := json.Marshal(config)
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	free := Package{"@internal-tools/free", "1.0.0"}
	assertPublicBatch(t, p, []Package{{priv.Name, "3.0.0"}, {"@internal/other", "1.0.0"}, free}, []Package{free})
	nodes := []planNode{
		{Package: priv, Resolved: mirror + priv.Name + "/-/widget-2.0.0.tgz", Integrity: privateDigest},
		{Package: pub, Parent: 1, Resolved: secondary + pub.Name + "/-/fixture-shared-1.0.0.tgz", Integrity: digest([]byte("fixture"))},
	}
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		if r.URL.Host != "api.osv.dev" || r.Header.Get("Authorization") != "" {
			t.Error("错误的情报来源或转发了凭据")
			return 400, ""
		}
		if r.Method == "POST" {
			data, _ := io.ReadAll(r.Body)
			var batch struct{ Queries []osvQuery }
			if json.Unmarshal(data, &batch) != nil || len(batch.Queries) != 1 || batch.Queries[0].Package.Name != pub.Name || batch.Queries[0].Version != pub.Version ||
				strings.Contains(string(data), "@team") || strings.Contains(string(data), ".invalid") || strings.Contains(string(data), privateDigest) {
				t.Error("外查范围有误")
				return 400, ""
			}
			return 200, `{"results":[{"vulns":[{"id":"MAL-SYNTHETIC","modified":"2025-01-01T00:00:00Z"}]}]}`
		}
		return 200, `{"id":"MAL-SYNTHETIC","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"fixture-shared"},"versions":["1.0.0"]}]}`
	})
	checkPlan(t, g, nodes)
	r := g.report(0)
	if r.ExitCode != Deny || len(r.Findings) != 1 || r.Findings[0].Rule != "osv-malicious" || r.Findings[0].Component != "npm:"+pub.Key() || r.Metrics.PublicEvidenceRequests != 2 || r.Metrics.TarballRequests != 0 {
		t.Fatal(r)
	}
	// 任一锁项不属于批准的仓库，整份锁在本地停止，不能先发送其他坐标。
	g2 := NewGate(p)
	defer g2.Close()
	g2.intel.client.Transport = responseFunc(func(*http.Request) (int, string) { t.Error("来源未通过仍发出查询"); return 400, "" })
	nodes[0].Resolved = "https://unapproved.example.invalid/" + priv.Name + "/-/widget-2.0.0.tgz"
	checkPlan(t, g2, nodes)
	if r := g2.report(0); r.ExitCode != Review || r.Metrics.PublicEvidenceRequests != 0 {
		t.Fatal(r)
	}

}

// 仅在明确启用时查询公开样本的 OSV 记录，不访问包仓库。
func TestPublicLiveSmoke(t *testing.T) {
	if os.Getenv("FETCHGATE_PUBLIC_SMOKE") != "1" {
		t.Skip("未启用联网验收")
	}
	i := newIntelligence()
	defer i.client.CloseIdleConnections()
	c := Package{"chalk", "5.6.1"}
	f := runQueries(t, i, []Package{c})[0]
	if f.ExitCode != Deny || f.Rule != "osv-malicious" || !slices.Contains(f.Evidence, "MAL-2025-46969") {
		t.Fatal(f)
	}
}

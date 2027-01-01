package guard

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func publicPolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(`{"version":"test","registry":"https://mirror.invalid/npm/","onlinePublic":true,"skipPackages":["@company/*"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRiskDecision(t *testing.T) {
	k := Package{"transitive", "1.0.0"}
	for _, c := range []struct {
		severity string
		code     int
		rule     string
	}{
		{"LOW", Allow, "osv-low-or-moderate"}, {"MEDIUM", Allow, "osv-low-or-moderate"},
		{"MODERATE", Allow, "osv-low-or-moderate"}, {"HIGH", Review, "osv-active-advisory"},
		{"CRITICAL", Review, "osv-active-advisory"}, {"", Allow, "osv-unrated"},
		{"unknown", Allow, "osv-unrated"}, {"malware", Deny, "osv-malicious"},
	} {
		t.Run(c.severity, func(t *testing.T) {
			p := publicPolicy(t)
			g := NewGate(p)
			defer g.Close()
			id := "GHSA-SYNTHETIC"
			if c.severity == "malware" {
				id = "MAL-SYNTHETIC"
			}
			g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
				if r.URL.Host != "api.osv.dev" {
					t.Fatalf("外查地址不正确 %s", r.URL.Host)
				}
				if r.Method == "POST" {
					raw, _ := io.ReadAll(r.Body)
					if strings.Contains(string(raw), "company") || !strings.Contains(string(raw), "transitive") {
						t.Fatal("白名单或传递依赖查询范围不正确")
					}
					return 200, fmt.Sprintf(`{"results":[{"vulns":[{"id":"%s","modified":"2024-01-01T00:00:00Z"}]}]}`, id)
				}
				return 200, fmt.Sprintf(`{"id":"%s","modified":"2024-01-01T00:00:00Z","database_specific":{"severity":"%s"},"affected":[{"package":{"name":"transitive","ecosystem":"npm"},"versions":["1.0.0"]}]}`, id, c.severity)
			})
			checkPackages(t, g, []Package{{"@company/private", "1.2.0"}, k, k})
			fs := g.findings
			if len(fs) != 1 || fs[0].Rule != c.rule || fs[0].ExitCode != c.code || len(fs[0].Evidence) != 1 || fs[0].Evidence[0] != id || g.intel.calls.Load() != 2 {
				t.Fatal(fs, g.intel.calls.Load())
			}
		})
	}
}

// 只保留公开公告的判定字段。测试不会请求公网或下载对应包体。
func TestMaliciousAdvisorySignals(t *testing.T) {
	const id = "GHSA-pjwm-rvh2-c87w"
	k := Package{"ua-parser-js", "0.7.29"}
	for _, tc := range []struct {
		name, fields, rule string
	}{
		{"嵌入恶意代码", `"database_specific":{"severity":"HIGH","cwe_ids":["CWE-506","CWE-912"]}`, "osv-malicious"},
		{"恶意别名", `"aliases":["CVE-2021-4229","MAL-2025-46974"]`, "osv-malicious"},
		{"仅有关联或文字", `"related":["MAL-2025-46974"],"aliases":["MAL-example"],"summary":"malware","database_specific":{"severity":"HIGH","cwe_ids":["CWE-912"]}`, "osv-active-advisory"},
		{"已撤销", `"withdrawn":"2025-02-01T00:00:00Z","database_specific":{"cwe_ids":["CWE-506"]}`, "osv-checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			retryTestCache(t, t.TempDir())
			cwd, p := t.TempDir(), publicPolicy(t)
			for pass := 0; pass < 2; pass++ {
				p.retry = newRetryWindow(cwd, []string{"ci"}, p.rawSHA256, time.Now)
				g := NewGate(p)
				g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
					if r.Method == "POST" {
						return 200, `{"results":[{"vulns":[{"id":"` + id + `","modified":"2025-01-01T00:00:00Z"}]}]}`
					}
					return 200, `{"id":"` + id + `","modified":"2025-01-01T00:00:00Z",` + tc.fields +
						`,"affected":[{"package":{"name":"ua-parser-js","ecosystem":"npm"},"versions":["0.7.29"]}]}`
				})
				checkPackages(t, g, []Package{k})
				g.Close()
				r := g.report(0)
				want, rule := Deny, tc.rule
				switch tc.rule {
				case "osv-checked":
					want = Allow
				case "osv-active-advisory":
					want = Review
					if pass == 1 {
						want, rule = Allow, "osv-advisory-continued"
					}
				}
				if r.ExitCode != want || g.intel.calls.Load() != 2 ||
					(rule == "osv-checked" && len(r.Findings) != 0) ||
					(rule != "osv-checked" && (len(r.Findings) != 1 || r.Findings[0].Rule != rule || len(r.Findings[0].Evidence) != 1 || r.Findings[0].Evidence[0] != id)) {
					t.Fatalf("第 %d 次结果 %+v", pass+1, r)
				}
				r.FinishRetry(io.Discard)
			}
		})
	}
}

// 重跑只确认已提示的风险，不改变后续新风险和恶意软件的处理。
func TestAdvisoryRetry(t *testing.T) {
	retryTestCache(t, t.TempDir())
	p := publicPolicy(t)
	dir := t.TempDir()
	cmd := []string{"install"}
	try := func(args []string, rule, id string, want int, continued bool) {
		t.Helper()
		p.retry = newRetryWindow(dir, args, p.rawSHA256, time.Now)
		g := NewGate(p)
		defer g.Close()
		code := Review
		if rule == "osv-malicious" {
			code = Deny
		} else if rule == "osv-checked" {
			code = Allow
		}
		f := finding(code, rule, "npm:widget@1.0.0")
		if id != "" {
			f.Severity = "critical"
			f.Evidence = []string{id}
			f.AdvisorySeverities = map[string]string{id: "critical"}
		}
		results := []Finding{f}
		g.decide(results, nil)
		v := results[0]
		report := g.report(0)
		if report.ExitCode != want || continued != (v.Rule == "osv-advisory-continued") ||
			(rule == "osv-checked" && len(report.Findings) != 0) || (rule != "osv-checked" && len(report.Findings) != 1) {
			t.Fatal(args, report)
		}
		report.FinishRetry(io.Discard)
	}
	try(cmd, "osv-active-advisory", "GHSA-first", Review, false)
	try(cmd, "osv-active-advisory", "GHSA-first", Allow, true)
	try([]string{"ci"}, "osv-active-advisory", "GHSA-first", Review, false)
	try(cmd, "osv-active-advisory", "GHSA-new", Review, false)
	try(cmd, "osv-active-advisory", "GHSA-first", Review, false)
	try(cmd, "osv-checked", "", Allow, false)
	try(cmd, "osv-active-advisory", "GHSA-first", Review, false)
	try(cmd, "osv-malicious", "MAL-1", Deny, false)
	try(cmd, "osv-malicious", "MAL-1", Deny, false)
	try(cmd, "osv-evidence-incomplete", "GHSA-first", Review, false)
}

func TestAdvisoryLevelChange(t *testing.T) {
	retryTestCache(t, t.TempDir())
	cwd := t.TempDir()
	p := publicPolicy(t)
	try := func(level string, want int) {
		t.Helper()
		p.retry = newRetryWindow(cwd, []string{"ci"}, p.rawSHA256, time.Now)
		g := NewGate(p)
		defer g.Close()
		g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
			if r.Method == "POST" {
				return 200, `{"results":[{"vulns":[{"id":"GHSA-a","modified":"2025-01-01T00:00:00Z"},{"id":"GHSA-b","modified":"2025-01-01T00:00:00Z"}]}]}`
			}
			id, severity := "GHSA-a", "CRITICAL"
			if strings.HasSuffix(r.URL.Path, "/GHSA-b") {
				id, severity = "GHSA-b", level
			}
			return 200, fmt.Sprintf(`{"id":"%s","modified":"2025-01-01T00:00:00Z","database_specific":{"severity":"%s"},"affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"]}]}`, id, severity)
		})
		checkPackages(t, g, []Package{{"demo", "1.0.0"}})
		r := g.report(0)
		if r.ExitCode != want || len(r.Findings) != 1 || g.intel.calls.Load() != 3 ||
			r.Findings[0].Severity != "critical" || r.Findings[0].AdvisorySeverities["GHSA-b"] != strings.ToLower(level) {
			t.Fatal(level, r)
		}
		r.FinishRetry(io.Discard)
	}
	// 包最高等级和公告编号完全相同，第二条公告升级时也必须再停一次。
	try("HIGH", Review)
	try("HIGH", Allow)
	try("CRITICAL", Review)
	try("CRITICAL", Allow)
	try("HIGH", Review)
	try("HIGH", Allow)
}

func TestMaliciousAcrossOutage(t *testing.T) {
	retryTestCache(t, t.TempDir())
	cwd := t.TempDir()
	p := publicPolicy(t)
	now := time.Unix(1800000000, 0)
	stale := newRetryWindow(cwd, []string{"ci"}, p.rawSHA256, func() time.Time { return now })
	k := Package{"demo", "1.0.0"}
	try := func(state string, want int, rule string) {
		t.Helper()
		now = now.Add(time.Second)
		p.retry = newRetryWindow(cwd, []string{"ci"}, p.rawSHA256, func() time.Time { return now })
		if state == "stale-clean" {
			p.retry = stale
		}
		g := NewGate(p)
		defer g.Close()
		g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
			switch state {
			case "offline":
				return 503, ""
			case "error":
				return 200, `{"results":[{"error":{"code":503}}]}`
			case "null-vulns":
				return 200, `{"results":[{"vulns":null}]}`
			case "clean", "stale-clean":
				return 200, `{"results":[{}]}`
			}
			if r.Method == "POST" {
				return 200, `{"results":[{"vulns":[{"id":"MAL-example","modified":"2025-01-01T00:00:00Z"}]}]}`
			}
			if state == "incomplete" {
				return 503, ""
			}
			return 200, `{"id":"MAL-example","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"]}]}`
		})
		checkPackages(t, g, []Package{k})
		r := g.report(0)
		calls := map[string]uint64{"clean": 1, "stale-clean": 1, "error": 1, "null-vulns": 1, "offline": 2, "incomplete": 3, "malicious": 2}
		if r.ExitCode != want || g.intel.calls.Load() != calls[state] || rule != "" && (len(r.Findings) != 1 || r.Findings[0].Rule != rule) {
			t.Fatal(state, r, g.intel.calls.Load())
		}
		r.FinishRetry(io.Discard)
	}
	try("offline", Review, "osv-network-unavailable")
	try("incomplete", Review, "osv-evidence-incomplete")
	try("offline", Review, "osv-network-unavailable")
	try("malicious", Deny, "osv-malicious")
	// 已知恶意的坐标改成白名单后不得外查，也不能安装。
	skipped := fixturePolicy(t, p.Registry, k.Key())
	skipped.OnlinePublic = true
	skipped.retry = newRetryWindow(t.TempDir(), []string{"add", k.Key()}, "another", func() time.Time { return now })
	gate := NewGate(skipped)
	gate.intel.client.Transport = responseFunc(func(*http.Request) (int, string) { t.Error("白名单不得外查"); return 400, "" })
	checkPlan(t, gate, []planNode{{Package: k}})
	gate.Close()
	if fs := gate.findings; len(fs) != 1 || fs[0].Rule != "osv-previously-malicious" || fs[0].Component != "npm:<redacted>" || fs[0].ExitCode != Deny || gate.intel.calls.Load() != 0 {
		t.Fatal(fs)
	}
	try("stale-clean", Deny, "osv-previously-malicious")
	try("error", Review, "osv-evidence-incomplete")
	try("null-vulns", Review, "osv-evidence-incomplete")
	try("offline", Deny, "osv-previously-malicious")
	try("offline", Deny, "osv-previously-malicious")
	now = now.Add(time.Hour)
	cwd = t.TempDir()
	try("offline", Deny, "osv-previously-malicious")
	k.Version = "1.0.1"
	try("offline", Review, "osv-network-unavailable")
	try("offline", Allow, "osv-network-continued")
	k.Version = "1.0.0"
	try("incomplete", Review, "osv-evidence-incomplete")
	try("offline", Deny, "osv-previously-malicious")
	try("clean", Allow, "")
	try("offline", Review, "osv-network-unavailable")
	try("offline", Allow, "osv-network-continued")
}

func TestMixedEvidenceKeepsMalware(t *testing.T) {
	retryTestCache(t, t.TempDir())
	p := publicPolicy(t)
	cwd := t.TempDir()
	p.retry = newRetryWindow(cwd, []string{"ci"}, p.rawSHA256, time.Now)
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/GHSA-a") {
			return nil, x509.UnknownAuthorityError{}
		}
		return responseFunc(func(r *http.Request) (int, string) {
			if r.Method == "POST" {
				return 200, `{"results":[{"vulns":[{"id":"GHSA-a","modified":"2025-01-01T00:00:00Z"},{"id":"MAL-x","modified":"2025-01-01T00:00:00Z"}]},{"error":"query failed"}]}`
			}
			return 200, `{"id":"MAL-x","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"]}]}`
		}).RoundTrip(r)
	})
	checkPackages(t, g, []Package{{"demo", "1.0.0"}, {"other", "1.0.0"}})
	r := g.report(0)
	if r.ExitCode != Deny || len(r.Findings) != 2 || r.Findings[0].Rule != "osv-malicious" ||
		r.Findings[1].Rule != "osv-evidence-incomplete" || r.Metrics.OSVPackagesChecked != 1 || g.intel.calls.Load() != 3 {
		t.Fatal(r)
	}
	if marked, err := p.retry.malware("npm:demo@1.0.0", false, false); !marked || err != nil {
		t.Fatal("同一公告批次的其他异常不应掩盖已确认的恶意包", err)
	}
}

func TestVersionSpecificSeverity(t *testing.T) {
	p := publicPolicy(t)
	g := NewGate(p)
	defer g.Close()
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			return 200, `{"results":[{"vulns":[{"id":"GHSA-a","modified":"2025-01-01T00:00:00Z"}]},{"vulns":[{"id":"GHSA-a","modified":"2025-01-01T00:00:00Z"}]}]}`
		}
		return 200, `{"id":"GHSA-a","modified":"2025-01-01T00:00:00Z","affected":[
			{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"],"database_specific":{"severity":"LOW"}},
			{"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"5.0.0"}]}],"database_specific":{"severity":"CRITICAL"}},
			{"package":{"ecosystem":"npm","name":"other"},"versions":["1.0.0"],"database_specific":{"cwe_ids":["CWE-506"]}}]}`
	})
	checkPackages(t, g, []Package{{"demo", "1.0.0"}, {"demo", "4.1.0"}})
	r := g.report(0)
	if r.ExitCode != Review || len(r.Findings) != 2 || r.Findings[0].ExitCode != Allow ||
		r.Findings[0].AdvisorySeverities["GHSA-a"] != "low" || r.Findings[1].Severity != "critical" || g.intel.calls.Load() != 2 {
		t.Fatal(r)
	}
}

func TestAllBatchesDespiteRisk(t *testing.T) {
	p := publicPolicy(t)
	g := NewGate(p)
	defer g.Close()
	var nodes []planNode
	for n := 0; n < 202; n++ {
		name := fmt.Sprintf("a%03d", n)
		nodes = append(nodes, planNode{Package: Package{name, "1.0.0"}, Parent: n, Resolved: p.Registry + name + "/-/" + name + "-1.0.0.tgz", Integrity: digest([]byte(name))})
	}
	g.intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		if r.Method == "GET" {
			return 200, `{"id":"GHSA-test","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"a000"},"versions":["1.0.0"],"database_specific":{"severity":"CRITICAL"}}]}`
		}
		var body struct{ Queries []osvQuery }
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("查询格式错误")
			return 400, ""
		}
		var list []string
		for _, q := range body.Queries {
			if q.Package.Name == "a000" {
				list = append(list, `{"vulns":[{"id":"GHSA-test","modified":"2025-01-01T00:00:00Z"}]}`)
			} else {
				list = append(list, "{}")
			}
		}
		return 200, `{"results":[` + strings.Join(list, ",") + "]}"
	})
	checkPlan(t, g, nodes)
	r := g.report(0)
	if r.ExitCode != Review || len(r.Findings) != 1 || r.Findings[0].Severity != "critical" || r.Metrics.OSVPackagesChecked != 202 || r.Metrics.OSVPackagesQueried != 202 || r.Metrics.PublicEvidenceRequests != 4 {
		t.Fatal(r, r.Metrics)
	}

}

// 同一公告可能覆盖同一包的多个版本，并落在多个查询批次。重跑必须重新读取公告。
func TestDetailReuseWithinCommand(t *testing.T) {
	p := publicPolicy(t)
	var pkgs []Package
	var versions []string
	for i := 0; i < 202; i++ {
		v := fmt.Sprintf("1.0.%d", i)
		pkgs = append(pkgs, Package{"example", v})
		versions = append(versions, v)
	}
	for _, severity := range []string{"LOW", "HIGH"} {
		g := NewGate(p)
		g.intel.client.Transport = responseFunc(func(req *http.Request) (int, string) {
			if req.Method == http.MethodPost {
				var body struct{ Queries []osvQuery }
				if json.NewDecoder(req.Body).Decode(&body) != nil {
					return 400, ""
				}
				var rows []string
				for range body.Queries {
					rows = append(rows, `{"vulns":[{"id":"GHSA-shared","modified":"2025-01-01T00:00:00Z"}]}`)
				}
				return 200, `{"results":[` + strings.Join(rows, ",") + `]}`
			}
			data, _ := json.Marshal(versions)
			return 200, fmt.Sprintf(`{"id":"GHSA-shared","modified":"2025-01-01T00:00:00Z","database_specific":{"severity":"%s"},"affected":[{"package":{"name":"example","ecosystem":"npm"},"versions":%s}]}`, severity, data)
		})
		checkPackages(t, g, pkgs)
		report := g.report(0)
		g.Close()
		if report.Metrics.PublicEvidenceRequests != 4 || report.Metrics.OSVPackagesChecked != 202 || len(report.Findings) != 202 || (report.ExitCode == Review) != (severity == "HIGH") {
			t.Fatal("应执行三次批量查询和一次详情查询，每次命令独立判级", report.Metrics, report.ExitCode)
		}
	}
}

func TestRetryDecision(t *testing.T) {
	cache, cwd := t.TempDir(), t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	p := publicPolicy(t)
	args := []string{"install"}
	k := Package{"transitive", "1.0.0"}
	invoke := func(query string, code int, rule string, calls uint64) {
		t.Helper()
		p.retry = newRetryWindow(cwd, args, p.rawSHA256, time.Now)
		g := NewGate(p)
		defer g.Close()
		g.intel.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
			if (query == "offline-timeout" || query == "server-timeout") && g.intel.calls.Load() == 2 {
				return nil, context.DeadlineExceeded
			}
			if query == "offline" || query == "offline-timeout" {
				return nil, errors.New("offline")
			}
			if query == "timeout" || r.Method == "GET" {
				return nil, context.DeadlineExceeded
			}
			if query == "recovered" && g.intel.calls.Load() == 1 {
				return nil, context.DeadlineExceeded
			}
			return responseFunc(func(*http.Request) (int, string) {
				switch query {
				case "server", "server-timeout":
					return 503, ""
				case "rate-limit":
					return 429, ""
				case "http-timeout":
					return 408, ""
				case "denied":
					return 403, ""
				case "bad-status":
					return 600, ""
				case "invalid":
					return 200, `{"results":[null]}`
				case "details":
					return 200, `{"results":[{"vulns":[{"id":"MAL-X","modified":"2024-01-01T00:00:00Z"}]}]}`
				default:
					return 200, `{"results":[{}]}`
				}
			}).RoundTrip(r)
		})
		checkPlan(t, g, []planNode{{Package: k, Integrity: digest([]byte("x"))}})
		r := g.report(0)
		if r.ExitCode != code || g.intel.calls.Load() != calls || rule != "" && (len(r.Findings) != 1 || r.Findings[0].Rule != rule) {
			t.Fatal(query, r, g.intel.calls.Load())
		}
		r.FinishRetry(io.Discard)
	}
	invoke("recovered", Allow, "", 2)
	for _, cause := range []string{"offline", "rate-limit", "server", "timeout", "http-timeout"} {
		first, continued := "osv-network-unavailable", "osv-network-continued"
		if cause == "timeout" || cause == "http-timeout" {
			first, continued = "osv-query-timeout", "osv-timeout-continued"
		}
		invoke(cause, Review, first, 2)
		invoke(cause, Allow, continued, 2)
		invoke("clean", Allow, "", 1)
	}
	invoke("offline", Review, "osv-network-unavailable", 2)
	invoke("offline-timeout", Allow, "osv-timeout-continued", 2)
	k.Version = "1.0.1"
	invoke("server-timeout", Review, "osv-query-timeout", 2)
	invoke("server", Allow, "osv-network-continued", 2)
	args = []string{"ci"}
	invoke("timeout", Review, "osv-query-timeout", 2)
	invoke("timeout", Allow, "osv-timeout-continued", 2)
	for _, bad := range []string{"details", "denied", "bad-status", "invalid"} {
		calls := map[string]uint64{"details": 3, "denied": 1, "bad-status": 1, "invalid": 1}
		invoke(bad, Review, "osv-evidence-incomplete", calls[bad])
	}
	invoke("clean", Allow, "", 1)
	invoke("offline", Review, "osv-network-unavailable", 2)
}

func TestInstallArgs(t *testing.T) {
	for _, cmd := range []string{
		"ci --silent", "install --workspace packages/client", "install --save-prefix ~", "install --loglevel warn --omit dev",
		"ci --legacy-peer-deps --no-fund --omit=dev", "add -D foo@^1 @scope/bar@latest --save-exact",
		"install --no-audit --prefer-offline --no-progress foo@~1.2.0 bar", "update foo bar --legacy-peer-deps", "update",
	} {
		args := strings.Fields(cmd)
		got := installArgs(args)
		if strings.Join(got, " ") != strings.Replace(cmd, "add ", "install ", 1) || strings.Join(args, " ") != cmd {
			t.Fatal(cmd, got)
		}
	}
	for _, cmd := range []string{
		"npm ci", "yarn add lib", "i foo", "up", "check .", "add", "npm pkg get name", "run dev", "test",
		"ci --cache=x", "install --prefix=other", "add --workspace --proxy=x", "add foo --proxy=false", "install -g foo",
		"install foo --@scope:registry=other",
		"add --policy=local", "add --registry=test", "ci --ignore-scripts=false",
	} {
		if installArgs(strings.Fields(cmd)) != nil {
			t.Fatal(cmd)
		}
	}
}

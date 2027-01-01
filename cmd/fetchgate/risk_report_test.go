package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fetchgate/internal/guard"
)

func TestSummaryAndRiskFile(t *testing.T) {
	cache, cwd := t.TempDir(), t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	r := guard.Report{TaskID: "11223344556677889900abcd", Operation: "install", ExitCode: guard.Review, Metrics: &guard.Metrics{OSVPackagesQueried: 1368, OSVPackagesChecked: 1368}}
	for n := 0; n < 90; n++ {
		component := fmt.Sprintf("npm:example-%d@1.0.0", n)
		r.Findings = append(r.Findings, guard.Finding{Rule: "osv-active-advisory", Severity: "high", Component: component, ExitCode: guard.Review, Evidence: []string{"GHSA-sample"}, Path: []string{"npm:<redacted>", component}})
	}
	r.Findings[0].AdditionalAdvisories = []string{"GHSA-secondary"}
	r.Findings = append(r.Findings, r.Findings[0], guard.Finding{Rule: "osv-unrated", Component: "npm:other@2.0.0"})
	var out bytes.Buffer
	writeRiskSummary(&out, cwd, r)
	if len(eventRules(r.Findings)) != 2 || strings.Count(out.String(), "\n") != 2 || !strings.Contains(out.String(), "1368/1368") || !strings.Contains(out.String(), "高危 90") || strings.Contains(out.String(), "GHSA") || strings.Contains(out.String(), "example-") {
		t.Fatal(out.String())
	}
	files, err := filepath.Glob(filepath.Join(cache, "FetchGate", "reports", "*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatal(err, files)
	}
	content, err := os.ReadFile(files[0])
	if err != nil || bytes.Count(content, []byte("GHSA-secondary")) != 1 || bytes.Count(content, []byte("GHSA-sample")) != 90 || !strings.Contains(string(content), "<redacted> → example-1@1.0.0") || !strings.Contains(string(content), "other@2.0.0") {
		t.Fatal("明细未完整保存")
	}
	r.Findings = nil
	if _, data := buildRiskReport(r); len(data) > 0 {
		t.Fatal("无风险时不应创建文件")
	}
}

func TestRiskReportAdvisoryLevels(t *testing.T) {
	f := guard.Finding{
		Rule: "osv-active-advisory", Severity: "critical", Component: "npm:demo@1.0.0", ExitCode: guard.Review,
		Evidence: []string{"GHSA-1", "GHSA-2"}, AdditionalAdvisories: []string{"GHSA-3", "GHSA-4", "GHSA-5"},
		AdvisorySeverities: map[string]string{"GHSA-1": "critical", "GHSA-2": "high", "GHSA-3": "moderate", "GHSA-4": "low", "GHSA-5": "unknown"},
	}
	r := guard.Report{ExitCode: guard.Review, Findings: []guard.Finding{f}}
	summary, data := buildRiskReport(r)
	for i, label := range []string{"严重", "高危", "中危", "低危", "未判级"} {
		if !strings.Contains(string(data), fmt.Sprintf("%s  https://osv.dev/vulnerability/GHSA-%d", label, i+1)) {
			t.Fatal("每条公告均需显示独立评级", string(data))
		}
	}
	f.AdvisorySeverities["GHSA-2"] = "critical"
	after, updated := buildRiskReport(r)
	if summary != after || !strings.Contains(string(updated), "严重  https://osv.dev/vulnerability/GHSA-2") {
		t.Fatal("同包最高级别未变时也须显示公告等级变化", after, string(updated))
	}
}

func TestVerifiedDeliveryIsNotRisk(t *testing.T) {
	r := guard.Report{Metrics: &guard.Metrics{VerifiedDeliveries: 1}}
	if summary, data := buildRiskReport(r); summary != "" || len(data) > 0 || len(eventRules(r.Findings)) > 0 {
		t.Fatal(summary, string(data))
	}
	r.Findings = []guard.Finding{{Component: "npm:fixture@1.0.0", Rule: "osv-advisory-continued", Severity: "high", Evidence: []string{"GHSA-sample"}}}
	summary, data := buildRiskReport(r)
	if !strings.Contains(summary, "高危 1") || !strings.Contains(summary, "重跑继续") || strings.Count(string(data), "osv.dev") != 1 {
		t.Fatal(summary, string(data))
	}
}

func TestMalwareReport(t *testing.T) {
	r := guard.Report{ExitCode: guard.Deny, Findings: []guard.Finding{{
		Component: "npm:chalk@5.6.1", Rule: "osv-malicious", ExitCode: guard.Deny, Evidence: []string{"MAL-2025-46969", "GHSA-malware"},
		AdditionalAdvisories: []string{"GHSA-low"}, AdvisorySeverities: map[string]string{"GHSA-low": "low"},
	}}}
	summary, data := buildRiskReport(r)
	if !strings.Contains(summary, "恶意包 1") || !bytes.Contains(data, []byte("chalk@5.6.1  /  强制拦截  /  osv-malicious")) ||
		!bytes.Contains(data, []byte("恶意  https://osv.dev/vulnerability/MAL-2025-46969")) ||
		!bytes.Contains(data, []byte("恶意  https://osv.dev/vulnerability/GHSA-malware")) ||
		!bytes.Contains(data, []byte("低危  https://osv.dev/vulnerability/GHSA-low")) {
		t.Fatal("恶意包报告必须区分强制拦截和可重试的暂停", string(data))
	}
	hidden := guard.Finding{Rule: "osv-previously-malicious", Component: "npm:<redacted>", ExitCode: guard.Deny}
	r.Findings = append(r.Findings, hidden, hidden)
	if summary, _ = buildRiskReport(r); !strings.Contains(summary, "恶意包 3") {
		t.Fatal("不同私有包脱敏后不能合并计数", summary)
	}
}

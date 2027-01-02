package main

import (
	"encoding/json"
	"strings"
	"testing"

	"fetchgate/internal/guard"
)

func TestStopNotice(t *testing.T) {
	for code, tip := range map[int]string{10: "已拦截", 11: "待复核", 12: "检测异常", 13: "子命令执行失败"} {
		r := guard.Report{ExitCode: code, Findings: []guard.Finding{
			{ExitCode: guard.Review, Rule: "lock-missing"},
			{ExitCode: guard.Deny, Rule: "operator-deny-coordinate", Component: "private-name", Evidence: []string{"private-data"}},
		}}
		got := stopNotice(r)
		if !strings.HasPrefix(got, "[FetchGate] ") || !strings.Contains(got, tip) || strings.Contains(got, "private-") ||
			(code == guard.Deny) != strings.Contains(got, "operator-deny-coordinate") || (code != guard.Deny && strings.Contains(got, "已拦截")) {
			t.Fatal(got)
		}
	}
	for rule, want := range map[string]string{"operator-deny-coordinate": "本地策略", "operator-deny-digest": "本地策略", "osv-malicious": "OSV", "osv-previously-malicious": "重新查询 OSV"} {
		got := stopNotice(guard.Report{ExitCode: guard.Deny, Findings: []guard.Finding{{ExitCode: guard.Deny, Rule: rule}}})
		if !strings.Contains(got, want) {
			t.Fatal(got)
		}
	}
	if got := stopNotice(guard.Report{}); got != "" {
		t.Fatal(got)
	}
}

func TestNodeConfigNotices(t *testing.T) {
	for rule, hints := range map[string][]string{
		"node-environment-override":      {"NODE_OPTIONS", "加载代码", "移除"},
		"node-tls-verification-disabled": {"NODE_TLS_REJECT_UNAUTHORIZED=0", "证书校验", "设为 1"},
		"npm-node-options-override":      {"node-options", "安装脚本", ".npmrc", "npm_config_node_options"},
	} {
		r := guard.Report{ExitCode: guard.Review, Findings: []guard.Finding{
			{ExitCode: guard.Review, Rule: rule, Component: "private-value"},
		}}
		got := stopNotice(r)
		for _, hint := range hints {
			if !strings.Contains(got, hint) || strings.Contains(got, "private-value") || strings.Contains(got, "NODE_PATH") {
				t.Fatal(got)
			}
		}
	}
}

func TestTaskEndPrivacy(t *testing.T) {
	r := guard.Report{Operation: "ci", ExitCode: guard.Deny, Findings: []guard.Finding{
		{ExitCode: guard.Deny, Rule: "operator-deny-coordinate", Component: "private-name", Evidence: []string{"private-detail"}},
	}}
	b, err := json.Marshal(taskEnd(r))
	if err != nil || strings.Contains(string(b), "private-") || !strings.Contains(string(b), "operator-deny-coordinate") || !strings.Contains(string(b), `"operation":"ci"`) {
		t.Fatal(string(b), err)
	}
}

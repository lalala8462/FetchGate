package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"fetchgate/internal/guard"
)

// 事件只包含去重的规则，不写入包名、公告或命令原文。
func eventRules(findings []guard.Finding) []string {
	var rules []string
	for _, f := range findings {
		if !slices.Contains(rules, f.Rule) {
			rules = append(rules, f.Rule)
		}
	}
	return rules
}

var levels = map[string]string{"critical": "严重", "high": "高危", "moderate": "中危", "low": "低危", "unknown": "未判级"}
var categories = []string{"恶意包", "严重", "高危", "含未判级公告", "中低危", "查询不可用仍继续", "查询未完成"}

func category(f guard.Finding) string {
	switch f.Rule {
	case "osv-malicious", "osv-previously-malicious":
		return "恶意包"
	case "osv-advisory-continued", "osv-active-advisory":
		return levels[f.Severity]
	case "osv-unrated":
		return "含未判级公告"
	case "osv-low-or-moderate":
		return "中低危"
	case "osv-timeout-continued", "osv-network-continued":
		return "查询不可用仍继续"
	}
	if strings.HasPrefix(f.Rule, "osv-") || f.Rule == "public-certificate-verification-failed" {
		return "查询未完成"
	}
	return ""
}

func buildRiskReport(r guard.Report) (string, []byte) {
	groups := map[string][]guard.Finding{}
	seen := map[string]bool{}
	var stats []string
	if m := r.Metrics; m != nil && m.OSVPackagesQueried > 0 {
		stats = append(stats, fmt.Sprintf("OSV 已完成 %d/%d 个包版本的风险查询", m.OSVPackagesChecked, m.OSVPackagesQueried))
	}
	for _, f := range r.Findings {
		// 跳过外查的包已经按真实坐标去重，脱敏后不能再按占位符合并。
		if label := category(f); label != "" && (!seen[f.Component] || f.Component == "npm:<redacted>") {
			seen[f.Component] = true
			groups[label] = append(groups[label], f)
		}
	}
	var body strings.Builder
	for _, label := range categories {
		rows := groups[label]
		if len(rows) == 0 {
			continue
		}
		stats = append(stats, fmt.Sprintf("%s %d", label, len(rows)))
		fmt.Fprintf(&body, "\n【%s】\n", label)
		for _, f := range rows {
			action := "提示后继续"
			if f.ExitCode == guard.Deny {
				action = "强制拦截"
			} else if f.Failed() {
				action = "停止安装"
			} else if strings.HasSuffix(f.Rule, "-continued") {
				action = "已提示风险，重跑继续"
			}
			fmt.Fprintf(&body, "\n%s  /  %s  /  %s\n", strings.TrimPrefix(f.Component, "npm:"), action, f.Rule)
			if len(f.Path) > 0 {
				chain := strings.ReplaceAll(strings.Join(f.Path, " → "), "npm:", "")
				fmt.Fprintln(&body, "   引入路径", chain)
			}
			for i, id := range slices.Concat(f.Evidence, f.AdditionalAdvisories) {
				level := levels[f.AdvisorySeverities[id]]
				if f.Rule == "osv-malicious" && i < len(f.Evidence) {
					level = "恶意"
				}
				fmt.Fprintf(&body, "   %s  https://osv.dev/vulnerability/%s\n", level, id)
			}
		}
	}
	if r.ExitCode == guard.Allow && len(groups["高危"])+len(groups["严重"]) > 0 {
		stats = append(stats, "已提示风险，本次重跑继续")
	}
	summary := strings.Join(stats, "，")
	if len(groups) == 0 {
		return summary, nil
	}
	head := fmt.Sprintf("FetchGate 依赖风险明细\n时间  %s\n任务  %s\n操作  %s\n结果  %s（退出码 %d）\n%s。\n",
		r.StartedAt, r.TaskID, r.Operation, r.Decision(), r.ExitCode, summary)
	return summary, []byte(head + "按包版本和最高风险分组。仅展示可确定的引入路径，命中公告不代表本机已被入侵。\n" + body.String())
}

func writeRiskSummary(out io.Writer, cwd string, r guard.Report) bool {
	summary, data := buildRiskReport(r)
	if summary != "" {
		fmt.Fprintln(out, "[FetchGate] "+summary+"。")
	}
	if len(data) == 0 {
		return true
	}
	file, err := guard.SaveRiskReport(cwd, r.TaskID, data, time.Now())
	if err != nil {
		fmt.Fprintln(out, "[FetchGate] 无法保存风险明细，请检查用户缓存权限。本次不记录新的重试许可。")
		return false
	}
	fmt.Fprintln(out, "[FetchGate] 风险明细文件", file)
	return true
}

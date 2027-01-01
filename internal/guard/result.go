package guard

import (
	"slices"
	"strings"
	"sync"
)

const (
	Allow        = 0
	Deny         = 10
	Review       = 11
	Fault        = 12
	ChildFailure = 13
)

type Finding struct {
	ExitCode                       int
	Rule, Component, Severity      string
	Evidence, AdditionalAdvisories []string
	AdvisorySeverities             map[string]string
	Path                           []string
}

func finding(code int, rule, component string) Finding {
	return Finding{ExitCode: code, Rule: rule, Component: component}
}

func (f Finding) Failed() bool { return f.ExitCode != Allow }

type Report struct {
	retry                        *retryWindow
	TaskID, StartedAt, Operation string
	ElapsedMS                    int64
	Metrics                      *Metrics
	ExitCode                     int
	ChildExitCode                int
	Findings                     []Finding
}

func (r Report) Decision() string {
	return map[int]string{Allow: "allow", Deny: "deny", Review: "review", Fault: "error", ChildFailure: "child-failure"}[r.ExitCode]
}

func failed(rule string, code int) Report {
	return Report{ExitCode: code, Findings: []Finding{finding(code, rule, "")}}
}

// 明确拒绝优先，其次是检测异常、待复核和 npm 执行失败。
func ExitCode(fs []Finding, child int) int {
	for _, code := range []int{Deny, Fault, Review} {
		for _, f := range fs {
			if f.ExitCode == code {
				return code
			}
		}
	}
	if child != 0 {
		return ChildFailure
	}
	return Allow
}

type Metrics struct {
	OSVPackagesQueried     uint64 `json:"osvPackagesQueried,omitempty"`
	OSVPackagesChecked     uint64 `json:"osvPackagesChecked,omitempty"`
	RegistryRequests       uint64 `json:"registryRequests"`
	MetadataRequests       uint64 `json:"metadataRequests"`
	TarballRequests        uint64 `json:"tarballRequests"`
	VerifiedDeliveries     uint64 `json:"verifiedDeliveries"`
	VerifiedBytes          uint64 `json:"verifiedBytes"`
	BlockedRequests        uint64 `json:"blockedRequests"`
	PublicEvidenceRequests uint64 `json:"publicEvidenceRequests"`
}
type Gate struct {
	Policy           *Policy
	intel            *intelligence
	token            string
	mu               sync.Mutex
	completed        bool
	findings         []Finding
	metrics          Metrics
	queried, checked uint64
}

func NewGate(p *Policy) *Gate    { return &Gate{Policy: p, intel: newIntelligence()} }
func (g *Gate) Close()           { g.intel.client.CloseIdleConnections() }
func (g *Gate) record(f Finding) { g.findings = append(g.findings, f) }

func (g *Gate) report(child int) Report {
	m := g.metrics
	m.OSVPackagesQueried, m.OSVPackagesChecked, m.PublicEvidenceRequests = g.queried, g.checked, g.intel.calls.Load()
	return Report{retry: g.Policy.retry, Metrics: &m, Findings: g.findings, ChildExitCode: child, ExitCode: ExitCode(g.findings, child)}
}

func (g *Gate) decide(results []Finding, skipped []string) {
	for _, component := range skipped {
		if hit, err := g.Policy.retry.malware(component, false, false); hit {
			g.record(finding(Deny, "osv-previously-malicious", "npm:<redacted>"))
		} else if err != nil {
			g.record(finding(Review, incomplete, "npm:<redacted>"))
		}
	}
	for i := range results {
		f := &results[i]
		if !strings.HasPrefix(f.Rule, "osv-") && f.Rule != certificateError {
			continue
		}
		g.queried++
		complete := slices.Contains([]string{"osv-checked", "osv-active-advisory", "osv-low-or-moderate", "osv-unrated"}, f.Rule)
		mark := f.Rule == "osv-malicious"
		if mark || complete {
			g.checked++
		}
		if !mark && !complete && continuedRules[f.Rule] == "" {
			continue
		}
		hit, err := g.Policy.retry.malware(f.Component, mark, complete)
		switch {
		case mark && err != nil:
			g.record(finding(Fault, "malware-marker-write-failed", f.Component))
		case !mark && hit:
			f.ExitCode, f.Rule = Deny, "osv-previously-malicious"
		case err != nil:
			f.ExitCode, f.Rule = Review, incomplete
		}
	}
	_ = g.Policy.retry.reconcile(results, false)
	for _, f := range results {
		if f.Rule != "osv-checked" {
			g.record(f)
		}
	}
}

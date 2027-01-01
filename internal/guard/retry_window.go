package guard

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"
)

type notice struct {
	Risk string
	At   int64
}
type notices map[string]notice
type retryWindow struct {
	*userCache
	command  string
	started  time.Time
	now      func() time.Time
	previous notices
}

func newRetryWindow(cwd string, args []string, policy string, now func() time.Time) *retryWindow {
	start := now()
	c := cacheFor(cwd, "retry")
	if c == nil || len(args) == 0 || policy == "" {
		return nil
	}
	id, err := filesystemID(c.root)
	if err != nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		c.root = strings.ToLower(c.root)
	}
	identity := append([]string{c.uid, c.root, id, policy}, args...)
	w := &retryWindow{userCache: c, command: sha256Bytes([]byte(strings.Join(identity, "\x00"))), started: start, now: now}
	if f, records, err := w.load(false); err == nil {
		w.previous = records
		f.Close()
	}
	return w
}

// 每条原命令一份记录。只有启动前已经存在、当前仍有效的同一风险能继续。
func (w *retryWindow) load(create bool) (*os.File, notices, error) {
	f, err := w.open(w.command, create, false)
	if err != nil {
		return nil, nil, err
	}
	var entries notices
	raw, e := readAtMost(f, 8<<20)
	if e != nil || json.Unmarshal(raw, &entries) != nil || entries == nil {
		entries = notices{}
	}
	return f, entries, nil
}

func (n notice) fresh(now time.Time) bool {
	age := now.Sub(time.Unix(0, n.At))
	return n.At > 0 && age >= 0 && age < 10*time.Minute
}

// 风险摘要包含包版本以及每条高危公告的等级。断网许可与高危许可互斥。
func (w *retryWindow) identity(f Finding) (string, string) {
	slot := sha256Bytes([]byte(w.command + "\x00" + f.Component))
	var values []string
	switch f.Rule {
	case "osv-network-unavailable", "osv-query-timeout":
		values = []string{"offline"}
	case "osv-active-advisory":
		for _, id := range f.Evidence {
			level := f.AdvisorySeverities[id]
			if !advisoryID.MatchString(id) || strings.HasPrefix(id, "MAL-") || level != "high" && level != "critical" {
				return slot, ""
			}
			values = append(values, id+":"+level)
		}
		slices.Sort(values)
	}
	if len(values) == 0 {
		return slot, ""
	}
	return slot, sha256Bytes([]byte(slot + "\x00" + strings.Join(slices.Compact(values), "\x00")))
}

// 查询后立即撤销消失或已变化的风险。报告成功交付后才保存本次新提示，重跑不延长窗口。
func (w *retryWindow) reconcile(results []Finding, save bool) error {
	if w == nil {
		return errCache
	}
	if len(results) == 0 || !save && len(w.previous) == 0 {
		return nil
	}
	f, records, err := w.load(save)
	if err != nil {
		return err
	}
	defer f.Close()
	now := w.now()
	var allow []int
	changed := false
	for i, r := range results {
		if save && !r.Failed() {
			continue
		}
		slot, risk := w.identity(r)
		before := records[slot]
		switch {
		case save:
			if risk == "" {
				return errCache
			}
			if !before.fresh(now) || before.Risk != risk && before.At <= w.started.UnixNano() {
				records[slot] = notice{risk, now.UnixNano()}
				changed = true
			}
		case before == w.previous[slot] && before.fresh(w.started):
			if risk != "" && risk == before.Risk && before.fresh(now) {
				allow = append(allow, i)
			} else {
				delete(records, slot)
				changed = true
			}
		}
	}
	if changed {
		maps.DeleteFunc(records, func(_ string, n notice) bool { return !n.fresh(now) })
		raw, err := json.Marshal(records)
		if err != nil || len(raw) > 8<<20 || writeCache(f, raw) != nil {
			return errCache
		}
	}
	for _, i := range allow {
		results[i].Rule, results[i].ExitCode = continuedRules[results[i].Rule], Allow
	}
	return nil
}

var continuedRules = map[string]string{
	"osv-network-unavailable": "osv-network-continued",
	"osv-query-timeout":       "osv-timeout-continued",
	"osv-active-advisory":     "osv-advisory-continued",
}

// 恶意记录跨项目、跨命令生效，不参与重试。只有较晚启动的完整查询可解除。
func (w *retryWindow) malware(component string, mark, clear bool) (bool, error) {
	if w == nil {
		return false, nil
	}
	key := sha256Bytes([]byte("malware-v1\x00" + component))
	f, err := w.open(key, mark, false)
	if !mark && os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, errCache
	}
	defer f.Close()
	if mark {
		return true, writeCache(f, []byte(fmt.Sprintf("%s %d\n", key, w.now().UnixNano())))
	}
	var saved string
	var stamp int64
	raw, err := readAtMost(f, 128)
	if err != nil || len(raw) == 0 {
		return false, err
	}
	if _, err := fmt.Sscanf(string(raw), "%s %d", &saved, &stamp); err != nil || saved != key || stamp <= 0 {
		return false, errCache
	}
	if clear && stamp <= w.started.UnixNano() {
		return false, writeCache(f, nil)
	}
	return true, nil
}

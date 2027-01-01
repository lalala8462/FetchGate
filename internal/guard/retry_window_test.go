package guard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func retryTestCache(t *testing.T, cache string) {
	t.Helper()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	if d, err := os.UserCacheDir(); err != nil || !samePath(d, cache) {
		t.Fatal("测试未隔离用户缓存")
	}
}

var offlineNotice = finding(Review, "osv-network-unavailable", "npm:private-name@1.0.0")

func continued(w *retryWindow, f Finding) bool {
	r := []Finding{f}
	return w.reconcile(r, false) == nil && !r[0].Failed()
}

func TestRetryWindow(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache")
	retryTestCache(t, cache)
	cwd := t.TempDir()
	args := []string{"install", "private name"}
	now := time.Unix(1800000000, 0)
	open := func(dir string, args []string, policy string) *retryWindow {
		return newRetryWindow(dir, args, policy, func() time.Time { return now })
	}
	current := func() *retryWindow { return open(cwd, args, "policy-a") }
	first, peer := current(), current()
	high := finding(Review, "osv-active-advisory", "npm:@team/lib@1.2.3")
	high.Evidence = []string{"GHSA-Y", "GHSA-X", "GHSA-Y"}
	high.AdvisorySeverities = map[string]string{"GHSA-X": "high", "GHSA-Y": "critical"}
	if continued(first, high) || continued(first, offlineNotice) {
		t.Fatal("首次检查不应继续")
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("未提示前不应写缓存")
	}
	notices := []Finding{high, offlineNotice}
	now = now.Add(time.Second)
	if first.reconcile(notices, true) != nil || continued(first, high) || continued(peer, offlineNotice) {
		t.Fatal("同次和更早的任务不能复用记录")
	}
	if !slices.Equal(high.Evidence, []string{"GHSA-Y", "GHSA-X", "GHSA-Y"}) {
		t.Fatal("不能改变报告中的公告顺序")
	}
	raw, err := os.ReadFile(filepath.Join(first.dir, first.command))
	if err != nil || len(raw) == 0 {
		t.Fatal(err)
	}
	for _, private := range []string{"team", "GHSA", "private", cwd, "policy-a"} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatal("记录包含敏感信息")
		}
	}
	for _, other := range []*retryWindow{
		open(cwd, args, "policy-b"), open(t.TempDir(), args, "policy-a"), open(cwd, []string{"add", args[1]}, "policy-a"),
		open(cwd, []string{"install " + args[1]}, "policy-a"),
	} {
		if continued(other, high) || continued(other, offlineNotice) {
			t.Fatal("策略、目录或命令未隔离")
		}
	}
	high.Evidence = []string{"GHSA-X", "GHSA-Y"}
	same := current()
	for _, comp := range []string{"npm:@team/lib@1.2.4", "npm:lib@1.2.3"} {
		other := high
		other.Component = comp
		if continued(same, other) {
			t.Fatal("另一版本或包被放行")
		}
	}
	now = now.Add(10*time.Minute - time.Nanosecond)
	if !continued(same, high) || !continued(same, offlineNotice) || peer.reconcile(notices, true) != nil {
		t.Fatal("原窗口仍有效")
	}
	now = now.Add(time.Nanosecond)
	if continued(same, high) || continued(current(), offlineNotice) {
		t.Fatal("过期或续期错误")
	}
	if same.reconcile(notices, true) != nil || continued(same, high) {
		t.Fatal("本次记录不能授权本次重试")
	}
	clean := []Finding{finding(Allow, "osv-checked", high.Component)}
	peer.reconcile(clean, false)
	if !continued(current(), high) {
		t.Fatal("较早任务撤销了新记录")
	}
	if current().reconcile(clean, false) != nil || continued(current(), high) || !continued(current(), offlineNotice) {
		t.Fatal("清除只应影响同一包版本")
	}
	for _, ids := range [][]string{nil, {"unknown"}, {"MAL-1"}, {"not valid"}} {
		bad := high
		bad.Evidence = ids
		bad.AdvisorySeverities = map[string]string{"MAL-1": "high", "not valid": "critical"}
		if current().reconcile([]Finding{bad}, true) == nil || continued(current(), bad) {
			t.Fatal("不应记录无效公告")
		}
	}
}

func TestRetryWindowBatch(t *testing.T) {
	retryTestCache(t, t.TempDir())
	dir := t.TempDir()
	open := func() *retryWindow { return newRetryWindow(dir, []string{"ci"}, "policy", time.Now) }
	var items []Finding
	for n := range 1500 {
		f := offlineNotice
		f.Component = fmt.Sprintf("npm:fixture-%d@1.2.3", n)
		items = append(items, f)
	}
	first := open()
	if first.reconcile(items, true) != nil {
		t.Fatal("无法批量保存")
	}
	files, err := os.ReadDir(first.dir)
	if err != nil || len(files) != 1 {
		t.Fatal("同一命令应只保存一份重试记录")
	}
	items = append(items, offlineNotice)
	if open().reconcile(items, false) != nil {
		t.Fatal("无法读取记录")
	}
	for n, f := range items {
		if f.Failed() != (n == 1500) {
			t.Fatalf("错误放行或漏放第 %d 项", n)
		}
	}
}

func TestRetryWindowMalwareMarker(t *testing.T) {
	retryTestCache(t, t.TempDir())
	cwd := t.TempDir()
	now := time.Unix(1800000000, 0)
	open := func() *retryWindow {
		return newRetryWindow(cwd, []string{"ci"}, "policy", func() time.Time { return now })
	}
	const name = "npm:demo@1.0.0"
	stale := open()
	now = now.Add(time.Second)
	marker := open()
	if _, err := marker.malware(name, true, false); err != nil {
		t.Fatal(err)
	}
	if marked, err := stale.malware(name, false, true); !marked || err != nil {
		t.Fatal("较早任务不能清除较新的恶意记录")
	}
	if marked, err := open().malware(name, false, false); !marked || err != nil {
		t.Fatal("已确认的恶意记录消失")
	}
	files, _ := os.ReadDir(marker.dir)
	if err := os.WriteFile(filepath.Join(marker.dir, files[0].Name()), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := open().malware(name, false, false); err == nil {
		t.Fatal("损坏记录不能视作已解除")
	}
	if _, err := open().malware(name, true, false); err != nil {
		t.Fatal(err)
	}
	if marked, err := open().malware(name, false, true); marked || err != nil {
		t.Fatal("完整查询应允许清除旧标记")
	}
}

func TestRetryWindowRejectsUnsafeCache(t *testing.T) {
	cwd := t.TempDir()
	args := []string{"ci"}
	var empty *retryWindow

	if continued(empty, offlineNotice) || empty.reconcile([]Finding{offlineNotice}, true) == nil {
		t.Fatal("缓存不可用时应停止")
	}
	retryTestCache(t, filepath.Join(cwd, "cache"))
	if w := newRetryWindow(cwd, args, "policy", time.Now); continued(w, offlineNotice) || w.reconcile([]Finding{offlineNotice}, true) == nil {
		t.Fatal("项目内不能写重试记录")
	}
	retryTestCache(t, t.TempDir())
	w := newRetryWindow(cwd, args, "policy", time.Now)
	if w.reconcile([]Finding{offlineNotice}, true) != nil {
		t.Fatal("无法写入首次停止")
	}
	ready := newRetryWindow(cwd, args, "policy", time.Now)
	if !continued(ready, offlineNotice) {
		t.Fatal("正常记录不可用")
	}
	outside := filepath.Join(t.TempDir(), "linked")
	if e := os.Link(filepath.Join(w.dir, w.command), outside); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(outside)
	ready.reconcile([]Finding{finding(Allow, "osv-checked", offlineNotice.Component)}, false)
	if continued(ready, offlineNotice) || ready.reconcile([]Finding{offlineNotice}, true) == nil {
		t.Fatal("硬链接被信任")
	}
	if after, e := os.ReadFile(outside); e != nil || !bytes.Equal(before, after) {
		t.Fatal("其他文件被覆盖")
	}
	if runtime.GOOS != "windows" {
		cache := t.TempDir()
		retryTestCache(t, cache)
		if err := os.Symlink(cwd, filepath.Join(cache, "FetchGate")); err != nil {
			t.Fatal(err)
		}
		if newRetryWindow(cwd, args, "policy", time.Now).reconcile([]Finding{offlineNotice}, true) == nil {
			t.Fatal("链接被信任")
		}
		retryTestCache(t, t.TempDir())
		private := newRetryWindow(cwd, args, "policy", time.Now)
		if private.reconcile([]Finding{offlineNotice}, true) != nil || os.Chmod(filepath.Join(private.dir, private.command), 0666) != nil {
			t.Fatal("无法模拟权限变更")
		}
		if continued(newRetryWindow(cwd, args, "policy", time.Now), offlineNotice) {
			t.Fatal("信任其他账号可写的记录")
		}
	}
}

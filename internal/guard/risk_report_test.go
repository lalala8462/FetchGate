package guard

import (
	"bytes"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const reportTaskID = "ab12cd34ef56ab12cd34ef56"

func TestSaveRiskReport(t *testing.T) {
	cache, cwd := filepath.Join(t.TempDir(), "独立缓存"), t.TempDir()
	retryTestCache(t, cache)
	stamp := time.Date(2026, 7, 3, 9, 1, 4, 0, time.Local)
	data := []byte("FetchGate 风险报告\n示例包 1.0.0\n")
	name := "FetchGate-20260703-090104-" + reportTaskID + ".txt"
	path, err := SaveRiskReport(cwd, reportTaskID, data, stamp)
	if err != nil || !filepath.IsAbs(path) || !samePath(path, filepath.Join(cache, "FetchGate", "reports", name)) {
		t.Fatal(path, err)
	}
	if other, e := SaveRiskReport(cwd, reportTaskID, []byte("替换"), stamp); e == nil || other != "" {
		t.Fatal("同名报告不能覆盖")
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, data) {
		t.Fatal("报告内容改变", err)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{filepath.Dir(path), path} {
		f, err := os.Open(item)
		if err != nil {
			t.Fatal(err)
		}
		isDir := item != path
		st, err := f.Stat()
		trusted := trustedRetryObject(f, account.Uid, isDir)
		if runtime.GOOS == "windows" && isDir && trustedRetryObject(f, "S-1-5-32-545", true) {
			t.Error("其他账号不应复用本账号的报告目录")
		}
		f.Close()
		if err != nil || !trusted {
			t.Fatal("报告或目录访问权限未限制", err)
		}
		if runtime.GOOS == "linux" && (isDir && st.Mode().Perm() != 0700 || !isDir && st.Mode().Perm() != 0600) {
			t.Fatal("报告或目录权限不正确", st.Mode())
		}
	}
	// 同一用户缓存可以同时保存重跑记录和多份报告。
	if err := newRetryWindow(cwd, []string{"ci"}, "policy", time.Now).reconcile([]Finding{offlineNotice}, true); err != nil {
		t.Fatal(err)
	}
	if next, err := SaveRiskReport(cwd, "0123456789abcdef01234567", data, stamp); err != nil || filepath.Dir(next) != filepath.Dir(path) {
		t.Fatal("已有缓存时保存报告失败", next, err)
	}
}

func TestSaveRiskReportRejectsUnsafeInput(t *testing.T) {
	cache, cwd := filepath.Join(t.TempDir(), "cache"), t.TempDir()
	retryTestCache(t, cache)
	data := []byte("测试报告")
	reject := func(id string, raw []byte) {
		t.Helper()
		if path, err := SaveRiskReport(cwd, id, raw, time.Now()); err == nil || path != "" {
			t.Fatal("不应写入报告", path)
		}
	}
	reject("../"+reportTaskID[3:], data)
	reject(reportTaskID[:23], data)
	reject(reportTaskID+"a", data)
	reject(reportTaskID, []byte{0xff})
	reject(reportTaskID, []byte("abc\x00def"))
	reject(reportTaskID, nil)
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("无效输入不应创建目录")
	}
	local := filepath.Join(cwd, "cache")
	retryTestCache(t, local)
	reject(reportTaskID, data)
	if _, err := os.Stat(local); !os.IsNotExist(err) {
		t.Fatal("不应在项目内创建缓存目录")
	}
	if runtime.GOOS == "linux" {
		retryTestCache(t, cache)
		dir := filepath.Join(cache, "FetchGate", "reports")
		if err := os.MkdirAll(dir, 0700); err != nil || os.Chmod(dir, 0777) != nil {
			t.Fatal("无法模拟共享缓存")
		}
		reject(reportTaskID, data)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("不应向共享目录写入文件", err)
		}
		if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0777 {
			t.Fatal("不得修改已有共享目录的权限")
		}
		base := t.TempDir()
		retryTestCache(t, base)
		if err := os.Symlink(cwd, filepath.Join(base, "FetchGate")); err != nil {
			t.Fatal(err)
		}
		reject(reportTaskID, data)
		if entries, err := os.ReadDir(cwd); err != nil || len(entries) != 0 {
			t.Fatal("缓存链接不能导致项目内写入", err)
		}
	}
}

package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func limitedRead(file string, limit int64) ([]byte, error) {
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return readAtMost(f, limit)
}

func readAtMost(r io.Reader, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("read limit")
	}
	return b, nil
}

func sha256Bytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func canonicalRoot(root string) (string, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(root) || !samePath(root, resolved) {
		return "", errors.New("noncanonical-project-root")
	}
	return resolved, nil
}

func samePath(a, b string) bool {
	r, err := filepath.Rel(a, b)
	return err == nil && r == "."
}

func pathInside(root, target string) bool {
	r, e := filepath.Rel(root, target)
	return e == nil && filepath.IsLocal(r)
}
func OutsideProject(cwd, target string) bool {
	root, e := filepath.EvalSymlinks(cwd)
	file, err := filepath.EvalSymlinks(target)
	return e == nil && err == nil && filepath.IsAbs(target) && !pathInside(root, file)
}

var errCache = errors.New("user-cache-unavailable")

type userCache struct{ dir, uid, root string }

func cacheFor(cwd, folder string) *userCache {
	base, e := os.UserCacheDir()
	account, err := user.Current()
	root, rootErr := canonicalRoot(cwd)
	if e != nil || err != nil || rootErr != nil || cwd == "" || account.Uid == "" || !filepath.IsAbs(base) || strings.IndexFunc(base, unicode.IsControl) >= 0 {
		return nil
	}
	if folder == "retry" {
		folder += "-" + sha256Bytes([]byte(account.Uid))
	}
	dir := filepath.Join(base, "FetchGate", folder)
	if pathInside(root, dir) || pathInside(dir, root) {
		return nil
	}
	return &userCache{dir, account.Uid, root}
}

// 报告和重试记录只写入项目外的用户专属目录。创建前检查已有祖先，打开后比对目录和文件身份。
func (c *userCache) open(name string, create, exclusive bool) (*os.File, error) {
	if c == nil {
		return nil, errCache
	}
	file := filepath.Join(c.dir, name)
	old, err := os.Lstat(file)
	flags := os.O_RDWR
	if os.IsNotExist(err) {
		if !create {
			return nil, os.ErrNotExist
		}
		flags |= os.O_CREATE | os.O_EXCL
		ancestor := filepath.Dir(c.dir)
		for {
			if _, err := os.Lstat(ancestor); !os.IsNotExist(err) {
				break
			}
			ancestor = filepath.Dir(ancestor)
		}
		if _, err := canonicalRoot(ancestor); err != nil || os.MkdirAll(filepath.Dir(c.dir), 0700) != nil {
			return nil, errCache
		}
		if err := createRetryDirectory(c.dir, c.uid); err != nil && !os.IsExist(err) {
			return nil, errCache
		}
	} else if err != nil || exclusive || !old.Mode().IsRegular() {
		return nil, errCache
	}
	if _, err := canonicalRoot(c.dir); err != nil {
		return nil, errCache
	}
	d, err := os.Open(c.dir)
	if err != nil {
		return nil, errCache
	}
	defer d.Close()
	if !trustedRetryObject(d, c.uid, true) {
		return nil, errCache
	}
	f, err := os.OpenFile(file, flags, 0600)
	if err != nil {
		return nil, errCache
	}
	before, e1 := d.Stat()
	after, e2 := os.Lstat(c.dir)
	opened, e3 := f.Stat()
	if e1 != nil || e2 != nil || e3 != nil || !os.SameFile(before, after) || old != nil && !os.SameFile(old, opened) || !trustedRetryObject(f, c.uid, false) {
		f.Close()
		return nil, errCache
	}
	return f, nil
}

func writeCache(f *os.File, data []byte) error {
	if _, err := f.WriteAt(data, 0); err != nil || f.Truncate(int64(len(data))) != nil || f.Sync() != nil {
		return errCache
	}
	return nil
}

func SaveRiskReport(cwd, taskID string, data []byte, now time.Time) (string, error) {
	if _, err := hex.DecodeString(taskID); err != nil || len(taskID) != 24 || len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", errCache
	}
	name := "FetchGate-" + now.Format("20060102-150405") + "-" + taskID + ".txt"
	f, err := cacheFor(cwd, "reports").open(name, true, true)
	if err != nil {
		return "", errCache
	}
	err = writeCache(f, data)
	if f.Close() != nil || err != nil {
		return "", errCache
	}
	return f.Name(), nil
}

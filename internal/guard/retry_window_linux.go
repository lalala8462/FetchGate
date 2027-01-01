package guard

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func createRetryDirectory(path, _ string) error {
	return os.Mkdir(path, 0700)
}

func trustedRetryObject(f *os.File, _ string, dir bool) bool {
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return info.IsDir()
	}
	// 只允许一个硬链接。锁随句柄关闭释放，争用时按证据不足处理。
	return info.Mode().IsRegular() && s.Nlink == 1 &&
		syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
}

func filesystemID(path string) (string, error) {
	f, e := os.Stat(path)
	if e != nil {
		return "", e
	}
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("file identity unavailable")
	}
	return fmt.Sprintf("%x:%x", s.Dev, s.Ino), nil
}

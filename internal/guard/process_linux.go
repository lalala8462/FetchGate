package guard

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

func terminalIOCTL(fd, request uintptr, value *int32) error {
	for {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(value)))
		if errno == 0 {
			return nil
		}
		if errno != syscall.EINTR {
			return os.NewSyscallError("ioctl", errno)
		}
	}
}

func restoreForeground(fd uintptr, group int32) error {
	// 此时包装器处于后台，取回终端时需暂时忽略 SIGTTOU，避免自身被挂起。
	if !signal.Ignored(syscall.SIGTTOU) {
		signal.Ignore(syscall.SIGTTOU)
		defer signal.Reset(syscall.SIGTTOU)
	}
	return terminalIOCTL(fd, syscall.TIOCSPGRP, &group)
}

func runManaged(cmd *exec.Cmd) (err error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	// 只有包装器本身在控制终端前台时才交接。管道、后台任务和无终端的构建不抢占前台。
	if cmd.Stdin == os.Stdin {
		fd := os.Stdin.Fd()
		var group int32
		if terminalIOCTL(fd, syscall.TIOCGPGRP, &group) == nil && int(group) == syscall.Getpgrp() {
			cmd.SysProcAttr.Foreground = true
			cmd.SysProcAttr.Ctty = int(fd)
			// 子进程在 exec 前已经切到前台，启动失败时也必须恢复。
			defer func() {
				if e := restoreForeground(fd, group); err == nil {
					err = e
				}
			}()
		}
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error {
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(e, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	if e := cmd.Start(); e != nil {
		return e
	}
	// 即使脚本先退出，也收回任务进程组中残留的后台进程。
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	return cmd.Wait()
}

package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// 在独立会话里使用伪终端，避免对运行 go test 的终端发送信号或切换前台进程组。
func TestManagedForegroundTerminal(t *testing.T) {
	const helper = "FETCHGATE_TEST_TTY_SESSION"
	if os.Getenv(helper) == "1" {
		checkManagedTerminal(t)
		return
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	var n int32
	for _, op := range []uintptr{syscall.TIOCSPTLCK, syscall.TIOCGPTN} {
		if err := terminalIOCTL(master.Fd(), op, &n); err != nil {
			t.Fatal(err)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedForegroundTerminal$")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	cmd.Env = append(os.Environ(), helper+"=1")
	cmd.Stdin = slave
	cmd.ExtraFiles = []*os.File{master}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("伪终端测试失败：%v\n%s", err, output)
	}
}

func checkManagedTerminal(t *testing.T) {
	master := os.NewFile(3, "ptmx")
	defer master.Close()
	checkForeground := func() {
		t.Helper()
		var group int32
		err := terminalIOCTL(os.Stdin.Fd(), syscall.TIOCGPGRP, &group)
		if err != nil || int(group) != syscall.Getpgrp() {
			t.Fatalf("未恢复终端前台进程组：%d，%v", group, err)
		}
	}
	checkForeground()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := master.WriteString("fetchgate\n"); err != nil {
		t.Fatal(err)
	}
	read := exec.CommandContext(ctx, "/bin/sh", "-c", `read -r line && test "$line" = fetchgate`)
	read.Stdin = os.Stdin
	if err := runManaged(read); err != nil {
		t.Fatalf("子命令无法从终端读取输入：%v，%v", err, ctx.Err())
	}
	checkForeground()

	// 子进程就绪后通过伪终端主端模拟 Ctrl-C，确认中断只送达前台任务。
	interrupt := exec.CommandContext(ctx, "/bin/sh", "-c", `printf '\003' >&3; read -r line`)
	interrupt.Stdin = os.Stdin
	interrupt.ExtraFiles = []*os.File{master}
	var exit *exec.ExitError
	if err := runManaged(interrupt); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGINT {
		t.Fatalf("前台子命令未收到 Ctrl-C：%v", err)
	}
	checkForeground()

	missing := exec.CommandContext(ctx, "/dev/null/missing")
	missing.Stdin = os.Stdin
	if err := runManaged(missing); err == nil {
		t.Fatal("不存在的命令意外启动")
	}
	checkForeground()
}

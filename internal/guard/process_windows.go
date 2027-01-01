package guard

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

var jobDLL = syscall.NewLazyDLL("kernel32.dll")
var createJob = jobDLL.NewProc("CreateJobObjectW")
var setJobInfo = jobDLL.NewProc("SetInformationJobObject")
var assignJob = jobDLL.NewProc("AssignProcessToJobObject")

type basicJobLimit struct {
	PerProcessUserTimeLimit, PerJobUserTimeLimit int64
	LimitFlags                                   uint32
	MinimumWorkingSetSize, MaximumWorkingSetSize uintptr
	ActiveProcessLimit                           uint32
	Affinity                                     uintptr
	PriorityClass, SchedulingClass               uint32
}
type extendedJobLimit struct {
	Basic                                                                        basicJobLimit
	IOCounters                                                                   [6]uint64
	ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed uintptr
}

func runManaged(cmd *exec.Cmd) error {
	job, _, _ := createJob.Call(0, 0)
	if job == 0 {
		return errors.New("task-job-create-failed")
	}
	defer syscall.CloseHandle(syscall.Handle(job))
	limit := extendedJobLimit{}
	limit.Basic.LimitFlags = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	ok, _, _ := setJobInfo.Call(job, 9, uintptr(unsafe.Pointer(&limit)), unsafe.Sizeof(limit))
	if ok == 0 {
		return errors.New("task-job-configure-failed")
	}
	cmd.WaitDelay = 5 * time.Second
	if e := cmd.Start(); e != nil {
		return e
	}
	handle, e := syscall.OpenProcess(0x0100|0x0001|0x1000, false, uint32(cmd.Process.Pid))
	if e == nil {
		ok, _, _ = assignJob.Call(job, uintptr(handle))
		syscall.CloseHandle(handle)
		if ok != 0 {
			return cmd.Wait()
		}
	}
	cmd.Process.Kill()
	cmd.Wait()
	return errors.New("task-job-bind-failed")
}

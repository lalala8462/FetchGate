package guard

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	retryAdvapi       = syscall.NewLazyDLL("advapi32.dll")
	retryDescriptor   = retryAdvapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	retrySecurityInfo = retryAdvapi.NewProc("GetSecurityInfo")
	retryGetAce       = retryAdvapi.NewProc("GetAce")
	retryLock         = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")
)

// Windows 不按 0700 创建目录。创建时显式限制为本用户、系统和本地管理员，并由记录文件继承。
func createRetryDirectory(path, uid string) error {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	acl, err := syscall.UTF16PtrFromString("D:P(A;OICI;FA;;;" + uid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	var sa syscall.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	ok, _, e := retryDescriptor.Call(uintptr(unsafe.Pointer(acl)), 1, uintptr(unsafe.Pointer(&sa.SecurityDescriptor)), 0)
	if ok == 0 {
		return e
	}
	defer syscall.LocalFree(syscall.Handle(sa.SecurityDescriptor))
	return syscall.CreateDirectory(name, &sa)
}

func trustedRetryObject(f *os.File, uid string, dir bool) bool {
	h := f.Fd()
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(syscall.Handle(h), &info) != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || !dir && info.NumberOfLinks != 1 {
		return false
	}
	// 对已存在的目录和记录逐个核对所有者与 DACL。仅接受本工具创建的普通允许条目。
	var owner *syscall.SID
	var acl *struct {
		revision, reserved  byte
		size, count, unused uint16
	}
	var descriptor syscall.Handle
	const fileObject, ownerAndDACL = 1, 0x1 | 0x4
	code, _, _ := retrySecurityInfo.Call(h, fileObject, ownerAndDACL, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&acl)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if code != 0 {
		return false
	}
	defer syscall.LocalFree(descriptor)
	trusted := func(s *syscall.SID) bool {
		id, e := s.String()
		return e == nil && (id == uid || id == "S-1-5-18" || id == "S-1-5-32-544")
	}
	if owner == nil || !trusted(owner) || acl == nil || acl.count == 0 {
		return false
	}
	for i := uint16(0); i < acl.count; i++ {
		var ace *struct {
			kind, flags    byte
			size           uint16
			mask, sidStart uint32
		}
		ok, _, _ := retryGetAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if ok == 0 || ace == nil || ace.kind != 0 || ace.size < 16 || !trusted((*syscall.SID)(unsafe.Pointer(&ace.sidStart))) {
			return false
		}
	}
	if dir {
		return true
	}
	// 句柄关闭即释放独占锁，争用时不等待。
	var off syscall.Overlapped
	const exclusiveNowait = 0x02 | 0x01
	ok, _, _ := retryLock.Call(h, exclusiveNowait, 0, 1, 0, uintptr(unsafe.Pointer(&off)))
	return ok != 0
}

func filesystemID(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	if e = syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

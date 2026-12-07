package connectorhost

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func inheritGuardLiveness(command *exec.Cmd, reader *os.File) (uint64, error) {
	handle := windows.Handle(reader.Fd())
	if err := windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return 0, err
	}
	command.SysProcAttr.AdditionalInheritedHandles = append(command.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(handle))
	return uint64(handle), nil
}

func guardSupported() error {
	if _, err := guardBootID(); err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err == nil {
		return windows.CloseHandle(job)
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return nil
	}
	return fmt.Errorf("connectorhost: inspect Job Object cleanup capability: %w", err)
}
func guardCleanupMethod() string {
	job, err := windows.CreateJobObject(nil, nil)
	if err == nil {
		_ = windows.CloseHandle(job)
		return "verified"
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return "best-effort"
	}
	return "verified"
}
func initializeGuard(cleanupMethod string) error { return nil }
func configureGuardCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}
func configureGuardChild(command *exec.Cmd, cleanupMethod string) {
	if cleanupMethod == "best-effort" {
		command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
		return
	}
	configureContainedCommand(command)
}

func guardBootID() (string, error) {
	var info struct {
		ID       windows.GUID
		Firmware uint32
		Flags    uint64
	}
	if err := windows.NtQuerySystemInformation(90, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return "", fmt.Errorf("connectorhost: read kernel boot identity: %w", err)
	}
	return info.ID.String(), nil
}

func guardIdentity(pid int) (string, error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(process)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &created, &exited, &kernel, &user); err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(created.HighDateTime)<<32|uint64(created.LowDateTime), 10), nil
}

func superviseGuardTree(command *exec.Cmd, parentGone <-chan struct{}, cleanupMethod string) (int, error) {
	if cleanupMethod == "best-effort" {
		waited := make(chan error, 1)
		go func() { waited <- command.Wait() }()
		select {
		case <-parentGone:
			// os.Process holds the original process handle, not a reused PID.
			// Killing this root cannot establish descendant termination.
			if err := command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return 1, err
			}
			<-waited
		case <-waited:
		}
		if command.ProcessState == nil {
			return 1, errors.New("connectorhost: best-effort root wait has no process state")
		}
		return command.ProcessState.ExitCode(), nil
	}
	job, err := startWindowsContainedCommand(command)
	if err != nil {
		_ = command.Wait()
		return 1, err
	}
	defer windows.CloseHandle(job)
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	rootExited := false
	select {
	case <-parentGone:
	case <-waited:
		rootExited = true
	}
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return 1, err
	}
	var info struct {
		User, Kernel, PeriodUser, PeriodKernel int64
		Faults, Total, Active, Terminated      uint32
	}
	// The Windows API takes an integer address, not a Go pointer parameter.
	var pin runtime.Pinner
	pin.Pin(&info)
	defer pin.Unpin()
	for {
		if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
			return 1, err
		}
		if info.Active == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !rootExited {
		<-waited
	}
	if command.ProcessState == nil {
		return 1, nil
	}
	return command.ProcessState.ExitCode(), nil
}

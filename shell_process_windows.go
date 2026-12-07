//go:build windows

package connectorhost

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func configureShellCommand(command *exec.Cmd) (func() error, func(), error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = windows.CloseHandle(job) }
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	var pin runtime.Pinner
	pin.Pin(&info)
	defer pin.Unpin()
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		cleanup()
		return nil, nil, err
	}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	command.Cancel = func() error {
		// Terminate descendants before Wait drains their inherited output pipes.
		// The helper's stdin gate prevents native effects before job assignment.
		jobErr := windows.TerminateJobObject(job, 1)
		if command.Process == nil {
			return errors.Join(jobErr, os.ErrProcessDone)
		}
		processErr := command.Process.Kill()
		if errors.Is(processErr, os.ErrProcessDone) {
			processErr = nil
		}
		return errors.Join(jobErr, processErr)
	}
	started := func() error {
		process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
		if err != nil {
			return err
		}
		defer windows.CloseHandle(process)
		return windows.AssignProcessToJobObject(job, process)
	}
	return started, cleanup, nil
}

func terminateInterruptedShell(processID int) error {
	if processID <= 0 {
		return nil
	}
	return errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: interrupted shell has no retained Job Object accounting witness; inspect diagnostics and reboot before retrying native effects"))
}

func terminateShellHelper(command *exec.Cmd) error { return command.Process.Kill() }

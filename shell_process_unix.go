//go:build !windows && !linux

package connectorhost

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureShellCommand(command *exec.Cmd) (func() error, func(), error) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		if command.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	}
	return func() error { return nil }, func() {}, nil
}

func terminateInterruptedShell(processID int) error {
	if processID <= 0 {
		return nil
	}
	return errors.Join(ErrProcessCleanupUncertain, errors.New("connectorhost: interrupted shell has no durable process birth identity; no PID was signalled; inspect diagnostics and reboot before retrying native effects"))
}

func terminateShellHelper(*exec.Cmd) error {
	return syscall.Kill(-syscall.Getpgrp(), syscall.SIGKILL)
}

package connectorhost

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func guardCleanupMethod() string { return "best-effort" }
func guardSupported() error {
	return errors.New("connectorhost: verified process-tree cleanup is unavailable on Darwin; native execution is blocked")
}
func initializeGuard() error { return guardSupported() }
func configureGuardCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
func configureGuardChild(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
func guardBootID() (string, error) {
	boot, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return "", err
	}
	boot = strings.ToLower(strings.TrimSpace(boot))
	if boot == "" {
		return "", errors.New("connectorhost: kernel boot-session identity unavailable")
	}
	return boot, nil
}
func guardIdentity(pid int) (string, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return "", err
	}
	if int(info.Proc.P_pid) != pid {
		return "", errors.New("connectorhost: process birth identity unavailable")
	}
	return fmt.Sprintf("%d:%d", info.Proc.P_starttime.Sec, info.Proc.P_starttime.Usec), nil
}

func superviseGuardTree(command *exec.Cmd, parentGone <-chan struct{}) (int, error) {
	return 1, guardSupported()
}

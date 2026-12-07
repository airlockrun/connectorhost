package connectorhost

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func guardCleanupMethod() string { return "best-effort" }
func guardSupported() error {
	_, err := guardBootID()
	return err
}
func initializeGuard(cleanupMethod string) error {
	if cleanupMethod != "best-effort" {
		return errors.New("connectorhost: Darwin requires labelled best-effort cleanup")
	}
	return nil
}
func configureGuardCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
func configureGuardChild(command *exec.Cmd, cleanupMethod string) {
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

// Kqueue observes exit without reaping the root; its PID/group cannot be reused
// until signalling ends. Escaped descendants are not covered by this attempt.
func superviseGuardTree(command *exec.Cmd, parentGone <-chan struct{}, cleanupMethod string) (int, error) {
	queue, err := unix.Kqueue()
	if err != nil {
		return 1, fmt.Errorf("create exit observation queue: %w", err)
	}
	defer unix.Close(queue)
	unix.CloseOnExec(queue)
	change := unix.Kevent_t{Ident: uint64(command.Process.Pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ENABLE | unix.EV_ONESHOT, Fflags: unix.NOTE_EXIT}
	_, err = unix.Kevent(queue, []unix.Kevent_t{change}, nil, nil)
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return 1, fmt.Errorf("register root exit observation: %w", err)
	}
	exited := errors.Is(err, unix.ESRCH)
	for !exited {
		select {
		case <-parentGone:
			exited = true
		default:
		}
		if exited {
			break
		}
		var events [1]unix.Kevent_t
		timeout := unix.NsecToTimespec((10 * time.Millisecond).Nanoseconds())
		count, err := unix.Kevent(queue, nil, events[:], &timeout)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 1, fmt.Errorf("observe root exit: %w", err)
		}
		exited = count > 0
	}
	if err := unix.Kill(-command.Process.Pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return 1, fmt.Errorf("signal retained root process group: %w", err)
	}
	err = command.Wait()
	if command.ProcessState == nil {
		return 1, err
	}
	return command.ProcessState.ExitCode(), nil
}

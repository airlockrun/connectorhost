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
	rootExited := exited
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
		if count > 0 {
			if events[0].Flags&unix.EV_ERROR != 0 {
				return 1, fmt.Errorf("root exit observation event: %w", unix.Errno(events[0].Data))
			}
			rootExited = events[0].Fflags&unix.NOTE_EXIT != 0
			exited = rootExited
		}
	}
	if err := signalDarwinGuardGroup(command.Process.Pid, rootExited); err != nil {
		return 1, fmt.Errorf("signal retained root process group: %w", err)
	}
	err = command.Wait()
	if command.ProcessState == nil {
		return 1, err
	}
	return command.ProcessState.ExitCode(), nil
}

func signalDarwinGuardGroup(pid int, rootExited bool) error {
	err := unix.Kill(-pid, unix.SIGKILL)
	if err == nil || errors.Is(err, unix.ESRCH) {
		return nil
	}
	if !errors.Is(err, unix.EPERM) {
		return err
	}
	// Darwin's group signal excludes zombies and returns EPERM when the
	// retained root is the group's only member. Accept that result only when
	// the unreaped root pins the group and the kernel lists no live members.
	// Escaped descendants remain outside this labelled best-effort attempt.
	const zombie = 5 // SZOMB in sys/proc.h.
	for {
		root, inspectErr := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if inspectErr != nil {
			return errors.Join(err, inspectErr)
		}
		if int(root.Proc.P_pid) != pid || int(root.Eproc.Pgid) != pid {
			return fmt.Errorf("%w: retained root pid=%d pgid=%d, expected group %d", err, root.Proc.P_pid, root.Eproc.Pgid, pid)
		}
		if root.Proc.P_stat == zombie {
			break
		}
		if !rootExited {
			return fmt.Errorf("%w: retained root %d state=%d without observed exit", err, pid, root.Proc.P_stat)
		}
		// NOTE_EXIT precedes the final SZOMB transition. Observe that transition
		// without reaping the root or accepting a live process as cleaned up.
		time.Sleep(10 * time.Millisecond)
	}
	members, inspectErr := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pid)
	if inspectErr != nil {
		return errors.Join(err, inspectErr)
	}
	if len(members) == 0 {
		return fmt.Errorf("%w: retained zombie group %d has no kernel-listed members", err, pid)
	}
	for _, member := range members {
		if int(member.Eproc.Pgid) != pid || member.Proc.P_stat != zombie {
			return fmt.Errorf("%w: group %d contains pid=%d pgid=%d state=%d", err, pid, member.Proc.P_pid, member.Eproc.Pgid, member.Proc.P_stat)
		}
	}
	return nil
}

package connectorhost

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func guardSupported() error {
	if _, err := guardBootID(); err != nil {
		return err
	}
	_, err := guardIdentity(os.Getpid())
	if err != nil {
		return err
	}
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err == nil {
		return unix.Close(fd)
	}
	if unavailableCleanupFacility(err) {
		return nil
	}
	return fmt.Errorf("connectorhost: inspect cleanup capability: %w", err)
}

func unavailableCleanupFacility(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}
func guardCleanupMethod() string {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		if unavailableCleanupFacility(err) {
			return "best-effort"
		}
		return "verified"
	}
	_ = unix.Close(fd)
	var enabled int32
	// Keep the pointer conversion in the syscall call so the runtime preserves
	// its storage across a syscall/stack transition.
	_, _, errno := syscall.Syscall6(unix.SYS_PRCTL, unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&enabled)), 0, 0, 0, 0)
	if unavailableCleanupFacility(errno) {
		return "best-effort"
	}
	return "verified"
}

func configureGuardCommand(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
func configureGuardChild(command *exec.Cmd, cleanupMethod string) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
func guardBootID() (string, error) {
	body, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

func guardIdentity(pid int) (string, error) {
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	end := strings.LastIndexByte(string(body), ')')
	if end < 0 {
		return "", errors.New("connectorhost: invalid process identity")
	}
	fields := strings.Fields(string(body[end+1:]))
	if len(fields) < 20 {
		return "", errors.New("connectorhost: incomplete process identity")
	}
	return fields[19], nil
}
func initializeGuard(cleanupMethod string) error {
	if cleanupMethod == "best-effort" {
		return nil
	}
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

// Each target must be an actual current child of this subreaper. The pidfd pins
// the target across exit/PID reuse; an unrelated process is never signalled.
func signalGuardChild(pid int) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	end := strings.LastIndexByte(string(body), ')')
	if end < 0 {
		return errors.New("connectorhost: invalid child process identity")
	}
	fields := strings.Fields(string(body[end+1:]))
	if len(fields) < 2 {
		return errors.New("connectorhost: incomplete child process identity")
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return err
	}
	if parent != os.Getpid() {
		return errors.New("connectorhost: refusing to signal a process outside the execution guard")
	}
	err = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

func guardChildren() ([]int, error) {
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var children []int
	for _, task := range tasks {
		body, err := os.ReadFile("/proc/self/task/" + task.Name() + "/children")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, value := range strings.Fields(string(body)) {
			pid, err := strconv.Atoi(value)
			if err != nil {
				return nil, err
			}
			if !seen[pid] {
				children = append(children, pid)
				seen[pid] = true
			}
		}
	}
	return children, nil
}

func superviseGuardTree(command *exec.Cmd, parentGone <-chan struct{}, cleanupMethod string) (int, error) {
	if cleanupMethod == "best-effort" {
		return superviseBestEffortGroup(command, parentGone)
	}
	root := command.Process.Pid
	exitCode := 1
	stopping := false
	rootExited := false
	defer command.Process.Release()
	for {
		select {
		case <-parentGone:
			stopping = true
		default:
		}
		for {
			var status unix.WaitStatus
			pid, err := unix.Wait4(-1, &status, unix.WNOHANG, nil)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.ECHILD) {
				if !rootExited {
					return exitCode, errors.New("connectorhost: execution guard lost its root wait identity")
				}
				return exitCode, nil
			}
			if err != nil {
				return exitCode, err
			}
			if pid == 0 {
				break
			}
			if pid == root {
				rootExited = true
				stopping = true
				if status.Exited() {
					exitCode = status.ExitStatus()
				}
			}
		}
		if stopping {
			children, err := guardChildren()
			if err != nil {
				return exitCode, err
			}
			for _, pid := range children {
				if err := signalGuardChild(pid); err != nil {
					return exitCode, err
				}
			}
		}
		// Keep the subreaper alive while an uninterruptible child remains. Only
		// kernel ECHILD, after root reaping, authorizes a durable stopped witness.
		time.Sleep(10 * time.Millisecond)
	}
}

func superviseBestEffortGroup(command *exec.Cmd, parentGone <-chan struct{}) (int, error) {
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_PID, command.Process.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 1, err
		}
		stopping := info.Signo != 0
		select {
		case <-parentGone:
			stopping = true
		default:
		}
		if stopping {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// WNOWAIT pins the unreaped root and group identity until signalling ends.
	// Detached descendants remain unverified; this is only an attempt receipt.
	if err := unix.Kill(-command.Process.Pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return 1, err
	}
	err := command.Wait()
	if command.ProcessState == nil {
		return 1, err
	}
	return command.ProcessState.ExitCode(), nil
}

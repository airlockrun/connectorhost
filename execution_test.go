package connectorhost

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

func runExecutionTestHelper(arguments []string) (bool, int) {
	if len(arguments) < 2 {
		return false, 0
	}
	writePID := func(path string, pid int) {
		if err := os.WriteFile(path, []byte(strconv.Itoa(pid)), 0o600); err != nil {
			panic(err)
		}
	}
	forever := func() {
		for {
			time.Sleep(time.Hour)
		}
	}
	switch arguments[0] {
	case "__guard_leaf":
		writePID(arguments[1], os.Getpid())
		forever()
	case "__guard_branch":
		child := exec.Command(os.Args[0], "__guard_leaf", arguments[1]+".leaf")
		configureGuardTestEscape(child)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		_ = child.Process.Release()
		writePID(arguments[1]+".branch", os.Getpid())
		forever()
	case "__guard_tree":
		child := exec.Command(os.Args[0], "__guard_branch", arguments[1])
		configureGuardTestEscape(child)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		_ = child.Process.Release()
		writePID(arguments[1]+".root", os.Getpid())
		forever()
	case "__guard_daemon":
		if len(arguments) != 4 {
			return true, 1
		}
		store, err := OpenStore(arguments[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		defer store.Close()
		command := exec.Command(os.Args[0], "__guard_tree", arguments[2])
		command.Stdout, command.Stderr = io.Discard, os.Stderr
		execution, err := store.prepareExecution(command, inventoryID, "runtime", true)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		input, err := command.StdinPipe()
		if err != nil {
			return true, 1
		}
		defer input.Close()
		if err := command.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		writePID(arguments[2]+".guard", command.Process.Pid)
		switch arguments[3] {
		case "prepared":
		case "armed":
			err = execution.arm(command)
		case "running":
			err = execution.started(command, input)
		default:
			return true, 1
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		if err := os.WriteFile(filepath.Join(arguments[1], "daemon-ready"), []byte(execution.record.ID), 0o600); err != nil {
			return true, 1
		}
		forever()
	default:
		return false, 0
	}
	return true, 0
}

func guardedTestStopContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

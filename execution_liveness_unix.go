//go:build !windows

package connectorhost

import (
	"os"
	"os/exec"
)

func inheritGuardLiveness(command *exec.Cmd, reader *os.File) (uint64, error) {
	command.ExtraFiles = append(command.ExtraFiles, reader)
	return uint64(3 + len(command.ExtraFiles) - 1), nil
}

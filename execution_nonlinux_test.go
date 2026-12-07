//go:build !linux

package connectorhost

import "os/exec"

func configureGuardTestEscape(*exec.Cmd) {}

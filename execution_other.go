//go:build !linux && !windows && !darwin

package connectorhost

import (
	"errors"
	"os/exec"
)

var errGuardUnavailable = errors.New("connectorhost: host-verified descendant cleanup is unavailable on this platform; native connector execution remains blocked")

func guardCleanupMethod() string { return "unavailable" }

func guardSupported() error                                      { return errGuardUnavailable }
func initializeGuard() error                                     { return errGuardUnavailable }
func guardBootID() (string, error)                               { return "", errGuardUnavailable }
func guardIdentity(int) (string, error)                          { return "", errGuardUnavailable }
func configureGuardCommand(*exec.Cmd)                            {}
func configureGuardChild(*exec.Cmd)                              {}
func superviseGuardTree(*exec.Cmd, <-chan struct{}) (int, error) { return 1, errGuardUnavailable }

//go:build !unix

package server

import "errors"

func enableLocalKillSubreaper() {}

func KillLocalTaskProcesses(_ string, _ ExecPrivilege) error { return errors.ErrUnsupported }

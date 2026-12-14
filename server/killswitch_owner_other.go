//go:build !darwin

package server

import "errors"

func enableLocalTaskOwnership() {}

func killDarwinTaskProcesses(string, ExecPrivilege) error { return errors.ErrUnsupported }

//go:build !windows

package main

import "errors"

func currentWindowsUserSID() (string, string, error) {
	return "", "", errors.New("automatic SID lookup is only supported on Windows; pass -s explicitly")
}

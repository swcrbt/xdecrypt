//go:build windows

package main

import (
	"fmt"
	"os"
	"os/user"
	"strings"
	"syscall"
)

func currentWindowsUserSID() (string, string, error) {
	// 优先使用 USERNAME，因为 NetSarang 的 key 使用短用户名，
	// 不是 DOMAIN\username；特殊环境下再回退到 os/user。
	userName := os.Getenv("USERNAME")
	if userName == "" {
		current, err := user.Current()
		if err != nil {
			return "", "", err
		}
		userName = current.Username
		if idx := strings.LastIndexAny(userName, `\`); idx >= 0 {
			userName = userName[idx+1:]
		}
	}

	host, err := os.Hostname()
	if err != nil {
		return "", "", err
	}

	// 原 Python 实现会先按计算机名查找本地账号；空 system 回退可以兼容
	// 本地查找失败的域账号或 Microsoft 账号。
	sid, _, _, err := syscall.LookupSID(host, userName)
	if err != nil {
		sid, _, _, err = syscall.LookupSID("", userName)
		if err != nil {
			return "", "", fmt.Errorf("lookup SID for %q: %w", userName, err)
		}
	}

	sidString, err := sid.String()
	if err != nil {
		return "", "", err
	}
	return userName, sidString, nil
}

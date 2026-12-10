//go:build !darwin && !linux

package main

import (
	"context"
	"strconv"
)

// Untested fallback: interface list + resolv.conf only.
func pingArgv(host string, v6 bool, secs int) []string {
	return []string{"ping", "-c", "1", "-W", strconv.Itoa(secs), host}
}

func platformNet(ctx context.Context, ni *NetInfo, verbose bool) {}

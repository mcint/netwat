//go:build darwin || linux

package main

import (
	"syscall"
	"unsafe"
)

// ttyWidth asks the terminal on fd for its column count (TIOCGWINSZ); 0 if fd isn't one.
func ttyWidth(fd uintptr) int {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.Col)
}

// isTerminal: fd is a terminal, whatever size it reports. /dev/null is not.
func isTerminal(fd uintptr) bool {
	var ws [4]uint16
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	return errno == 0
}

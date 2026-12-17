//go:build !darwin && !linux

package main

// ttyWidth: no terminal-size query here; the caller falls back to 100 columns.
func ttyWidth(fd uintptr) int { return 0 }

func isTerminal(uintptr) bool { return false }

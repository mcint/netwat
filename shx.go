package main

// Exec helpers beside sh (probes.go): the same best-effort contract and raw
// capture, for commands sh's fixed 1.5s cap doesn't fit. system_profiler takes
// ~3.7s on macOS 15, and dns-sd never exits, so it is read until an answer.

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

func recordRaw(ctx, cctx context.Context, argv []string, out string, err error, t0 time.Time) {
	rl := rawFrom(ctx)
	if rl == nil {
		return
	}
	rc := RawCmd{Cmd: strings.Join(argv, " "), Out: out, MS: ms(time.Since(t0))}
	if err != nil {
		rc.Err = shortErr(cctx, err)
	}
	rl.add(rc)
}

// shCap is sh with a caller-chosen cap; timedOut reports that the cap cut it short.
func shCap(ctx context.Context, cap time.Duration, name string, args ...string) (out string, timedOut bool) {
	if _, err := exec.LookPath(name); err != nil {
		return "", false
	}
	cctx, cancel := context.WithTimeout(ctx, cap)
	defer cancel()
	t0 := time.Now()
	b, err := exec.CommandContext(cctx, name, args...).Output()
	recordRaw(ctx, cctx, append([]string{name}, args...), string(b), err, t0)
	return string(b), cctx.Err() != nil
}

// shUntil streams stdout line by line and kills the command as soon as stop
// accepts a line, or at the cap. It returns everything read, partial or not.
func shUntil(ctx context.Context, cap time.Duration, stop func(line string) bool, name string, args ...string) string {
	if _, err := exec.LookPath(name); err != nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, cap)
	defer cancel()
	t0 := time.Now()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	pipe, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		recordRaw(ctx, cctx, append([]string{name}, args...), "", err, t0)
		return ""
	}
	var sb strings.Builder
	sc := bufio.NewScanner(pipe)
	stopped := false
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteByte('\n')
		if stop(sc.Text()) {
			stopped = true
			break
		}
	}
	capHit := cctx.Err() != nil
	cancel() // kills the command if it is still running
	werr := cmd.Wait()
	errCtx := context.Background()
	switch {
	case stopped:
		werr = nil // we ended it on purpose
	case errors.Is(ctx.Err(), context.Canceled):
		werr = errors.New("canceled (another source answered)")
	case capHit:
		werr, errCtx = context.DeadlineExceeded, cctx
	}
	recordRaw(ctx, errCtx, append([]string{name}, args...), sb.String(), werr, t0)
	return sb.String()
}

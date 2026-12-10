package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestShUntilStopsAtAnswer(t *testing.T) {
	rl := &rawLog{}
	ctx := withRaw(context.Background(), rl)
	t0 := time.Now()
	out := shUntil(ctx, 3*time.Second, func(l string) bool { return l == "answer" },
		"sh", "-c", "echo first; echo answer; sleep 5; echo never")
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("waited %v after the answer", d)
	}
	if out != "first\nanswer\n" {
		t.Fatalf("out %q", out)
	}
	if all := rl.All(); len(all) != 1 || !strings.HasPrefix(all[0].Cmd, "sh -c") || all[0].Out != out {
		t.Fatalf("raw %+v", all)
	}
}

func TestShUntilKeepsPartialOutputAtCap(t *testing.T) {
	rl := &rawLog{}
	ctx := withRaw(context.Background(), rl)
	out := shUntil(ctx, 300*time.Millisecond, func(string) bool { return false },
		"sh", "-c", "echo partial; sleep 5")
	if out != "partial\n" {
		t.Fatalf("out %q", out)
	}
	if rl.All()[0].Err != "timeout" {
		t.Fatalf("raw err %q", rl.All()[0].Err)
	}
}

func TestShCap(t *testing.T) {
	rl := &rawLog{}
	ctx := withRaw(context.Background(), rl)
	out, timedOut := shCap(ctx, 3*time.Second, "sh", "-c", "echo ok")
	if out != "ok\n" || timedOut {
		t.Fatalf("%q %v", out, timedOut)
	}
	t0 := time.Now()
	_, timedOut = shCap(ctx, 200*time.Millisecond, "sh", "-c", "sleep 5")
	if !timedOut || time.Since(t0) > 2*time.Second {
		t.Fatalf("timedOut=%v after %v", timedOut, time.Since(t0))
	}
	if len(rl.All()) != 2 {
		t.Fatalf("raw %d", len(rl.All()))
	}
	if out, _ := shCap(ctx, time.Second, "netcheck-no-such-command"); out != "" {
		t.Fatal("missing command produced output")
	}
}

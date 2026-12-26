// Command netcheck is never-wait network triage: every probe runs at once under
// a hard cap, and a verdict names the likely layer and the next step.
package main

import (
	"os"

	"github.com/mcint/netcheck/internal/app"
)

// Link-time stamps: -ldflags "-X main.devN=<commit count>", and bundleRev from
// the single-file bundle (tools/gorun).
var devN, bundleRev string

func main() { os.Exit(app.Main(os.Args[1:], devN, bundleRev)) }

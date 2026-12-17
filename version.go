package main

// Versioning: bump baseVersion (at least the patch) with every landed change.
// Builds identify themselves further from Go's embedded VCS stamp:
//   0.5.1+8533cc4[.dirty]          plain `go build` inside the repo
//   0.5.1.dev12+8533cc4            with -ldflags "-X main.devN=$(git rev-list --count HEAD)"

import (
	"runtime/debug"
	"strings"
)

const baseVersion = "0.5.21"

var devN string // set via -ldflags -X main.devN=<commit count>

// bundleRev is set by the single-file bundle, which builds outside the repo.
var bundleRev string

var version = buildVersion()

func buildVersion() string {
	var rev string
	var dirty bool
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
	}
	if rev == "" {
		rev, dirty = strings.CutSuffix(bundleRev, ".dirty")
	}
	return versionString(baseVersion, devN, rev, dirty)
}

func versionString(base, devN, rev string, dirty bool) string {
	var b strings.Builder
	b.WriteString(base)
	if devN != "" {
		b.WriteString(".dev" + devN)
	}
	if rev != "" {
		if len(rev) > 7 {
			rev = rev[:7]
		}
		b.WriteString("+" + rev)
		if dirty {
			b.WriteString(".dirty")
		}
	}
	return b.String()
}

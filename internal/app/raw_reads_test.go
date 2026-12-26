package app

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Every function that reads stored text raw, how many times, and why. Adding
// one is a decision: say here why Str or Lines won't do, and check that the
// value never reaches a terminal or an error unescaped.
var rawReads = map[string]struct {
	n   int
	why string
}{
	"loadRuns":     {1, "network key, looked up in placeNames"},
	"learnOldRuns": {4, "network ID and domain, written back into nets and WHERE clauses"},
	"oldRunFP":     {1, "command output for the neighbour-table parser"},
	"lanHistory":   {3, "command output for the neighbour-table parsers"},
	"loadNets":     {4, "network key and domain, compared with the live network"},
	"loadTags":     {2, "network key"},
	"loadFixes":    {1, "network key"},
	"runNet":       {1, "network key"},
	"placeNames":   {1, "network key"},
}

func TestRawReadsAreListed(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	got := map[string]int{}
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			name := "(package level, " + p + ")"
			if fn, ok := d.(*ast.FuncDecl); ok {
				name = fn.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "RawUnsafeToPrint" {
					got[name]++
				}
				return true
			})
		}
	}
	for name, n := range got {
		if rawReads[name].n != n {
			t.Errorf("%s reads stored text raw %d times, listed %d: use Row.Str or Row.Lines, or list it here with a reason", name, n, rawReads[name].n)
		}
	}
	for name := range rawReads {
		if got[name] == 0 {
			t.Errorf("%s is listed but no longer reads raw", name)
		}
	}
}

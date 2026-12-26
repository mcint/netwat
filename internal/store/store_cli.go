//go:build !modernc

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The sqlite3 CLI backend: one `sqlite3` process per Exec or Query, SQL on
// stdin, results as -json on stdout. Values are bound by literal quoting
// (bindLiterals), the one place this backend has to be careful.

const storeBackend = "sqlite3-cli"

const cliTimeout = 10 * time.Second // whole process; SQLite's own busy wait is 2s

type cliStore struct {
	bin, path string
	args      []string
}

var (
	cliOnce sync.Once
	cliBin  string
	cliVer  [3]int
	cliErr  error
)

func openBackend(path string) (Store, error) {
	cliOnce.Do(func() {
		cliBin, cliErr = exec.LookPath("sqlite3")
		if cliErr != nil {
			cliErr = errors.New("history needs the sqlite3 CLI (>= 3.33) on PATH, and none was found: install sqlite3, or build netcheck with -tags modernc")
			return
		}
		out, err := exec.Command(cliBin, "--version").Output()
		if err != nil {
			cliErr = fmt.Errorf("%s --version: %v", cliBin, err)
			return
		}
		cliVer, cliErr = sqliteVersion(string(out))
		if cliErr != nil {
			cliErr = fmt.Errorf("%s: %w; install a newer sqlite3, or build netcheck with -tags modernc", cliBin, cliErr)
		}
	})
	if cliErr != nil {
		return nil, cliErr
	}
	abs, err := filepath.Abs(path) // never let a path look like a flag
	if err != nil {
		return nil, err
	}
	// -init /dev/null: ignore ~/.sqliterc (it could change the output mode).
	// -safe (3.37+): no .shell, .system, ATTACH or extensions, belt and braces.
	args := []string{"-init", "/dev/null", "-batch", "-bail", "-json"}
	if cliVer[0] > 3 || cliVer[1] >= 37 {
		args = append(args, "-safe")
	}
	return &cliStore{bin: cliBin, path: abs, args: append(args, abs)}, nil
}

var sqliteVerRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)`)

// sqliteVersion parses `sqlite3 --version`; -json output needs 3.33 or newer.
func sqliteVersion(s string) ([3]int, error) {
	m := sqliteVerRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return [3]int{}, fmt.Errorf("unrecognised sqlite3 version %q", trunc(strings.TrimSpace(s), 40))
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	if v[0] < 3 || (v[0] == 3 && v[1] < 33) {
		return v, fmt.Errorf("sqlite3 %d.%d.%d is too old (need >= 3.33 for -json)", v[0], v[1], v[2])
	}
	return v, nil
}

func (s *cliStore) Close() error { return nil }

func (s *cliStore) Exec(stmts ...Stmt) error {
	var b strings.Builder
	// secure_delete: forgotten values are overwritten in the file, not just unlinked
	b.WriteString(".timeout 2000\nPRAGMA secure_delete = ON;\nBEGIN IMMEDIATE;\n")
	for _, st := range stmts {
		q, err := bindLiterals(st.SQL, st.Args)
		if err != nil {
			return err
		}
		b.WriteString(q)
		b.WriteString("\n;\n")
	}
	b.WriteString("COMMIT;\n")
	_, err := s.run(b.String())
	return err
}

func (s *cliStore) Query(sql string, args ...any) ([]map[string]any, error) {
	q, err := bindLiterals(sql, args)
	if err != nil {
		return nil, err
	}
	out, err := s.run(".timeout 2000\n" + q + "\n;\n")
	if err != nil {
		return nil, err
	}
	rows := []map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(out)) // nothing at all for no rows
	dec.UseNumber()
	for {
		var part []map[string]any
		if err := dec.Decode(&part); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("sqlite3 -json: %v", err)
		}
		for _, r := range part {
			for k, v := range r {
				if n, ok := v.(json.Number); ok {
					if i, err := n.Int64(); err == nil {
						r[k] = i
					} else {
						r[k], _ = n.Float64()
					}
				}
			}
		}
		rows = append(rows, part...)
	}
	return rows, nil
}

func (s *cliStore) run(script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, s.bin, s.args...)
	c.Stdin = strings.NewReader(script)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("sqlite3: %s", trunc(msg, 300))
	}
	if msg := strings.TrimSpace(errb.String()); msg != "" { // -bail should make this unreachable
		return nil, fmt.Errorf("sqlite3: %s", trunc(msg, 300))
	}
	return out.Bytes(), nil
}

func trunc(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

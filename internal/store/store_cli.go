//go:build !modernc

package store

import (
	"bytes"
	"context"
	"encoding/hex"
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
// stdin, results as -json on stdout, or -quote where -json is broken. Values are bound by literal quoting
// (bindLiterals), the one place this backend has to be careful.

const storeBackend = "sqlite3-cli"

const cliTimeout = 10 * time.Second // whole process; SQLite's own busy wait is 2s

type cliStore struct {
	bin, path string
	args      []string
	quoted    bool // read results in -quote mode
}

var (
	cliOnce sync.Once
	cliBin  string
	cliVer  [3]int
	cliErr  error
	cliQuot bool
)

func openBackend(path string) (Store, error) {
	cliOnce.Do(func() {
		cliBin, cliErr = exec.LookPath("sqlite3")
		if cliErr != nil {
			cliErr = errors.New("history needs the sqlite3 CLI (>= 3.33) on PATH, and none was found: install sqlite3, or build netwat with -tags modernc")
			return
		}
		out, err := exec.Command(cliBin, "--version").Output()
		if err != nil {
			cliErr = fmt.Errorf("%s --version: %v", cliBin, err)
			return
		}
		cliVer, cliErr = sqliteVersion(string(out))
		if cliErr != nil {
			cliErr = fmt.Errorf("%s: %w; install a newer sqlite3, or build netwat with -tags modernc", cliBin, cliErr)
			return
		}
		cliQuot = mangles(cliBin, cliVer)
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
	args := []string{"-init", "/dev/null", "-batch", "-bail"}
	if cliVer[0] > 3 || cliVer[1] >= 37 {
		args = append(args, "-safe")
	}
	return &cliStore{bin: cliBin, path: abs, args: append(args, abs), quoted: cliQuot}, nil
}

// mangles reports whether this sqlite3 loses control characters in -json
// output: 3.45.1 (Ubuntu 24.04) prints ESC as u001b, without the backslash,
// which can't be told from the same letters. Asked, not assumed from the
// version, except that releases before 3.44 are known to be fine.
func mangles(bin string, ver [3]int) bool {
	if ver[0] == 3 && ver[1] < 44 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-init", "/dev/null", "-batch", "-json", ":memory:", "SELECT char(27) AS c").Output()
	var r []struct{ C string }
	return err != nil || json.Unmarshal(out, &r) != nil || len(r) != 1 || r[0].C != "\x1b"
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
	_, err := s.run(b.String(), "-json")
	return err
}

func (s *cliStore) Query(sql string, args ...any) ([]Row, error) {
	q, err := bindLiterals(sql, args)
	if err != nil {
		return nil, err
	}
	script := ".timeout 2000\n" + q + "\n;\n"
	if s.quoted {
		out, err := s.run(script, "-quote", "-header")
		if err != nil {
			return nil, err
		}
		return parseQuoted(out)
	}
	out, err := s.run(script, "-json")
	if err != nil {
		return nil, err
	}
	rows := []Row{}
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
			rows = append(rows, Row{r})
		}
	}
	return rows, nil
}

// parseQuoted reads -quote -header output: a line of quoted column names, then
// rows of SQL literals. Text is verbatim inside '…', with ” for a quote, so a
// value may itself span lines.
func parseQuoted(b []byte) ([]Row, error) {
	bad := func(i int) error { return fmt.Errorf("sqlite3 -quote: unexpected output at byte %d", i) }
	rows := []Row{}
	var names []string
	var vals []any
	for i := 0; i < len(b); {
		var v any
		isText := b[i] == '\''
		if isText || (b[i] == 'X' && i+1 < len(b) && b[i+1] == '\'') {
			start := i
			if !isText {
				i++
			}
			var sb strings.Builder
			for i++; ; i++ {
				if i >= len(b) {
					return nil, bad(start)
				}
				if b[i] == '\'' {
					if i+1 < len(b) && b[i+1] == '\'' {
						i++
					} else {
						break
					}
				}
				sb.WriteByte(b[i])
			}
			i++
			v = sb.String()
			if !isText {
				raw, err := hex.DecodeString(sb.String())
				if err != nil {
					return nil, bad(start)
				}
				v = string(raw)
			}
		} else {
			start := i
			for i < len(b) && b[i] != ',' && b[i] != '\n' {
				i++
			}
			word := string(b[start:i])
			if n, err := strconv.ParseInt(word, 10, 64); err == nil {
				v = n
			} else if f, err := strconv.ParseFloat(word, 64); err == nil {
				v = f
			} else if word != "NULL" {
				return nil, bad(start)
			}
		}
		if i >= len(b) || (b[i] != ',' && b[i] != '\n') || (names == nil && !isText) {
			return nil, bad(i)
		}
		vals = append(vals, v)
		end := b[i] == '\n'
		i++
		if !end {
			if i >= len(b) {
				return nil, bad(i)
			}
			continue
		}
		if names == nil {
			for _, n := range vals {
				names = append(names, n.(string))
			}
		} else {
			if len(vals) != len(names) {
				return nil, bad(i)
			}
			r := make(map[string]any, len(names))
			for k, n := range names {
				r[n] = vals[k]
			}
			rows = append(rows, Row{r})
		}
		vals = nil
	}
	return rows, nil
}

func (s *cliStore) run(script string, mode ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, s.bin, append(mode, s.args...)...)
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

//go:build !modernc

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

func openBackend(path string) (store, error) {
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

func (s *cliStore) Exec(stmts ...stmt) error {
	var b strings.Builder
	b.WriteString(".timeout 2000\nBEGIN IMMEDIATE;\n")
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

// bindLiterals replaces each ? placeholder in sql (outside string literals,
// quoted identifiers and comments) with the SQL literal for the next arg.
// Substituted text is never rescanned. Numbered (?1) and named (:x @x $x)
// parameters are rejected rather than silently bound to NULL. A statement may
// not begin with '.', so nothing can reach the shell's dot-command parser:
// within a literal the shell is mid-statement, and dot-commands are only read
// between statements.
func bindLiterals(sql string, args []any) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(sql), ".") {
		return "", errors.New("store: statement may not start with '.'")
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case c == '\'' || c == '"' || c == '`' || c == '[':
			end := byte(c)
			if c == '[' {
				end = ']'
			}
			j := i + 1
			for ; j < len(sql); j++ {
				if sql[j] == end {
					if end != ']' && j+1 < len(sql) && sql[j+1] == end { // doubled quote
						j++
						continue
					}
					break
				}
			}
			if j >= len(sql) {
				return "", fmt.Errorf("store: unterminated %c in SQL", c)
			}
			b.WriteString(sql[i : j+1])
			i = j
		case c == '-' && i+1 < len(sql) && sql[i+1] == '-':
			j := strings.IndexByte(sql[i:], '\n')
			if j < 0 {
				j = len(sql) - i
			}
			b.WriteString(sql[i : i+j])
			i += j - 1
		case c == '/' && i+1 < len(sql) && sql[i+1] == '*':
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 {
				return "", errors.New("store: unterminated comment in SQL")
			}
			b.WriteString(sql[i : i+2+j+2])
			i += 2 + j + 1
		case c == '?':
			if i+1 < len(sql) && sql[i+1] >= '0' && sql[i+1] <= '9' {
				return "", errors.New("store: numbered parameters (?N) are not supported")
			}
			if n >= len(args) {
				return "", fmt.Errorf("store: %d args for more placeholders", len(args))
			}
			lit, err := sqlLiteral(args[n])
			if err != nil {
				return "", fmt.Errorf("store: arg %d: %w", n+1, err)
			}
			b.WriteString(lit)
			n++
		case (c == ':' || c == '@' || c == '$') && i+1 < len(sql) && isIdent(sql[i+1]):
			return "", fmt.Errorf("store: named parameters (%c...) are not supported", c)
		default:
			b.WriteByte(c)
		}
	}
	if n != len(args) {
		return "", fmt.Errorf("store: %d args for %d placeholders", len(args), n)
	}
	return b.String(), nil
}

func isIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// sqlLiteral is the SQL text for one value. Text gets single quotes doubled,
// which is SQLite's only escape inside '...' (backslash means nothing there).
func sqlLiteral(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "NULL", nil
	case string:
		if strings.IndexByte(x, 0) >= 0 {
			return "", errors.New("NUL byte in text (the sqlite3 shell would truncate it)")
		}
		if strings.IndexFunc(x, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' || r == 0x7f }) >= 0 {
			// the shell's line reader eats \r (and may mangle other controls):
			// pass such text as hex, which no reader can alter
			return "CAST(X'" + hex.EncodeToString([]byte(x)) + "' AS TEXT)", nil
		}
		return "'" + strings.ReplaceAll(x, "'", "''") + "'", nil
	case []byte:
		return "X'" + hex.EncodeToString(x) + "'", nil
	case int:
		return strconv.FormatInt(int64(x), 10), nil
	case int8:
		return strconv.FormatInt(int64(x), 10), nil
	case int16:
		return strconv.FormatInt(int64(x), 10), nil
	case int32:
		return strconv.FormatInt(int64(x), 10), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	case uint:
		return strconv.FormatUint(uint64(x), 10), nil
	case uint8:
		return strconv.FormatUint(uint64(x), 10), nil
	case uint16:
		return strconv.FormatUint(uint64(x), 10), nil
	case uint32:
		return strconv.FormatUint(uint64(x), 10), nil
	case uint64:
		if x > math.MaxInt64 {
			return "", errors.New("uint64 overflows SQLite INTEGER")
		}
		return strconv.FormatUint(x, 10), nil
	case float32:
		return floatLiteral(float64(x))
	case float64:
		return floatLiteral(x)
	}
	return "", fmt.Errorf("unsupported type %T", v)
}

func floatLiteral(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite float %v", f)
	}
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0" // keep REAL affinity: 2.0 must not become INTEGER 2
	}
	return s, nil
}

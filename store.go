package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// store is the whole contract between history and SQLite. Two backends
// implement it: the sqlite3 CLI (default, zero dependencies; store_cli.go) and
// modernc.org/sqlite (pure Go, -tags modernc; store_modernc.go).
//
// Values: bind string, nil, any int/uint kind, float32/64, []byte. Results come
// back as string, int64, float64 or nil. Blobs are write-only through this
// interface: select hex(col) to read one (sqlite3 -json cannot print bytes).
// Both backends check SQL and values with bindLiterals, so a call that works
// with one works with the other.
type store interface {
	// Exec runs the statements in order inside one transaction: all or none.
	Exec(stmts ...stmt) error
	// Query runs one statement and returns its rows; no rows is an empty slice.
	Query(sql string, args ...any) ([]map[string]any, error)
	Close() error
}

// stmt is one SQL statement with ?-placeholders and their values.
type stmt struct {
	SQL  string
	Args []any
}

func openStore(path string) (store, error) { return openBackend(path) }

// colStr, colInt and colFloat read a result column whatever the backend
// decoded it as.
func colStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

func colInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	}
	return 0
}

func colFloat(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	}
	return 0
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

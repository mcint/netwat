package main

import (
	"fmt"
	"strconv"
)

// store is the whole contract between history and SQLite. Two backends
// implement it: the sqlite3 CLI (default, zero dependencies; store_cli.go) and
// modernc.org/sqlite (pure Go, -tags modernc; store_modernc.go).
//
// Values: bind string, nil, any int/uint kind, float32/64, []byte. Results come
// back as string, int64, float64 or nil. Blobs are write-only through this
// interface: select hex(col) to read one (sqlite3 -json cannot print bytes).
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

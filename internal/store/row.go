package store

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/mcint/netcheck/internal/termsafe"
)

// Row is one result row. The database keeps text exactly as the network sent
// it, so a stored name can hold terminal escape sequences. A Row's columns are
// private: Str and Lines, the short way to read text, always return it safe to
// print, and so does formatting a whole Row. Getting the original back takes
// RawUnsafeToPrint.
type Row struct{ cols map[string]any }

// Str is column k as one line of printable text, "" for NULL.
func (r Row) Str(k string) string { return termsafe.Line(text(r.cols[k])) }

// Lines is Str for multi-line text, such as command output.
func (r Row) Lines(k string) string { return termsafe.Lines(text(r.cols[k])) }

// RawUnsafeToPrint is column k exactly as stored, control characters and all.
// It's for parsing, and for values that are compared with or bound back into
// the database. Never print it, or put it in an error. Each use is listed in
// TestRawReadsAreListed, with a reason.
func (r Row) RawUnsafeToPrint(k string) string { return text(r.cols[k]) }

// Null reports whether k is NULL or missing.
func (r Row) Null(k string) bool { return r.cols[k] == nil }

func (r Row) Int(k string) int64 {
	switch x := r.cols[k].(type) {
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

func (r Row) Float(k string) float64 {
	switch x := r.cols[k].(type) {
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

// Format covers every fmt verb, so even %#v of a Row is safe.
func (r Row) Format(f fmt.State, _ rune) {
	var ks []string
	for k := range r.cols {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for i, k := range ks {
		ks[i] = termsafe.Line(k) + "=" + r.Str(k)
	}
	fmt.Fprint(f, "{"+strings.Join(ks, " ")+"}")
}

// text is a value as either backend decoded it.
func text(v any) string {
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

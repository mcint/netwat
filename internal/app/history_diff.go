package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mcint/netcheck/internal/linediff"
	"github.com/mcint/netcheck/internal/store"
)

// historyDiff: `history diff [A] [B]`. A and B are run ids, or negative
// offsets from the newest run (-1 is the last); the default is -2 -1, and a
// lone A is compared with -1. Rows are matched by identity, ignoring ms
// jitter; raw outputs whose sha changed get a unified diff.
func historyDiff(w io.Writer, args []string) int {
	if len(args) > 2 {
		fmt.Fprintln(os.Stderr, "netcheck: usage: history diff [A] [B]   (run ids, or -1 for the last run)")
		return 3
	}
	refs := []string{"-2", "-1"}
	copy(refs, args)
	if len(args) == 1 {
		refs[1] = "-1"
	}
	s, err := openExisting()
	if err != nil {
		fmt.Fprintln(os.Stderr, "netcheck:", err)
		return 1
	}
	defer s.Close()
	var ids [2]int64
	for i, ref := range refs {
		if ids[i], err = resolveRun(s, ref); err != nil {
			fmt.Fprintln(os.Stderr, "netcheck: history diff:", err)
			if errors.Is(err, errUsage) {
				return 3
			}
			return 1
		}
	}
	if err := writeDiff(w, s, ids[0], ids[1]); err != nil {
		fmt.Fprintln(os.Stderr, "netcheck: history diff:", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("usage")

func resolveRun(s store.Store, ref string) (int64, error) {
	n, err := strconv.ParseInt(ref, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%w: %q is not a run id or a negative offset (-1 = last run)", errUsage, ref)
	}
	var rows []map[string]any
	if n > 0 {
		rows, err = s.Query("SELECT id FROM runs WHERE id = ?", n)
	} else {
		rows, err = s.Query("SELECT id FROM runs ORDER BY id DESC LIMIT 1 OFFSET ?", -n-1)
	}
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("no run %s", ref)
	}
	return store.Int(rows[0]["id"]), nil
}

type diffRow struct {
	key, label, status, detail string
}

type diffRaw struct {
	key, cmd, sha, out, err string
}

func writeDiff(w io.Writer, s store.Store, a, b int64) error {
	var head [2]string
	for i, id := range []int64{a, b} {
		rows, err := s.Query("SELECT ts, netid FROM runs WHERE id = ?", id)
		if err != nil {
			return err
		}
		ts, _ := time.Parse(time.RFC3339Nano, store.Str(rows[0]["ts"]))
		head[i] = fmt.Sprintf("run %d (%s, net %s)", id, ts.Format("2006-01-02 15:04:05"), termSafe(store.Str(rows[0]["netid"])))
	}
	fmt.Fprintf(w, "%s → %s\n", head[0], head[1])

	ra, err := loadDiffRows(s, a)
	if err != nil {
		return err
	}
	rb, err := loadDiffRows(s, b)
	if err != nil {
		return err
	}
	if !writeRowDiff(w, ra, rb) {
		fmt.Fprintln(w, "no row changes")
	}

	xa, err := loadDiffRaw(s, a)
	if err != nil {
		return err
	}
	xb, err := loadDiffRaw(s, b)
	if err != nil {
		return err
	}
	if !writeRawDiff(w, xa, xb, a, b) {
		fmt.Fprintln(w, "no raw changes")
	}
	return nil
}

// loadDiffRows returns a run's rows by section, each keyed by identity
// (section, kind, class, fam, name, target) plus an occurrence count.
func loadDiffRows(s store.Store, id int64) (map[string][]diffRow, error) {
	rows, err := s.Query(`SELECT section, kind, class, fam, name, target, status, detail
		FROM rows WHERE run_id = ? ORDER BY rowid`, id)
	if err != nil {
		return nil, err
	}
	out := map[string][]diffRow{}
	seen := map[string]int{}
	for _, r := range rows {
		f := func(k string) string { return store.Str(r[k]) }
		key := strings.Join([]string{f("section"), f("kind"), f("class"), f("fam"), f("name"), f("target")}, "\x1f")
		seen[key]++
		key += "#" + strconv.Itoa(seen[key])
		var label []string
		for _, p := range []string{f("kind"), f("class"), famLabel(f("fam")), f("name")} {
			if p != "" {
				label = append(label, p)
			}
		}
		if t := f("target"); t != "" {
			label = append(label, "@"+t)
		}
		sec := f("section")
		out[sec] = append(out[sec], diffRow{key, strings.Join(label, " "), f("status"), f("detail")})
	}
	return out, nil
}

func famLabel(fam string) string {
	if fam == "" {
		return ""
	}
	return "v" + fam
}

func sectionOrder(a, b map[string][]diffRow) []string {
	var out []string
	known := map[string]bool{}
	for _, p := range phaseOrder {
		known[p] = true
		if a[p] != nil || b[p] != nil {
			out = append(out, p)
		}
	}
	var extra []string
	for _, m := range []map[string][]diffRow{a, b} {
		for sec := range m {
			if !known[sec] {
				known[sec] = true
				extra = append(extra, sec)
			}
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// writeRowDiff prints changed and removed rows in A's order, then added rows
// in B's, per phase; phases without changes are omitted.
func writeRowDiff(w io.Writer, a, b map[string][]diffRow) bool {
	changed := false
	for _, sec := range sectionOrder(a, b) {
		inB := map[string]diffRow{}
		for _, r := range b[sec] {
			inB[r.key] = r
		}
		inA := map[string]bool{}
		var lines []string
		for _, ra := range a[sec] {
			inA[ra.key] = true
			rb, ok := inB[ra.key]
			switch {
			case !ok:
				lines = append(lines, "  - "+rowText(ra))
			case ra.status != rb.status || ra.detail != rb.detail:
				l := "  ~ " + termSafe(ra.label) + ": " + ra.status
				if ra.status != rb.status {
					l += " → " + rb.status
				}
				if ra.detail != rb.detail {
					l += fmt.Sprintf("; detail %q → %q", ra.detail, rb.detail)
				}
				lines = append(lines, l)
			}
		}
		for _, rb := range b[sec] {
			if !inA[rb.key] {
				lines = append(lines, "  + "+rowText(rb))
			}
		}
		if len(lines) > 0 {
			changed = true
			fmt.Fprintln(w, "── "+sec)
			fmt.Fprintln(w, strings.Join(lines, "\n"))
		}
	}
	return changed
}

func rowText(r diffRow) string {
	t := termSafe(r.label) + ": " + r.status
	if r.detail != "" {
		t += " " + termSafe(r.detail)
	}
	return t
}

func loadDiffRaw(s store.Store, id int64) (map[string]diffRaw, error) {
	rows, err := s.Query(`SELECT rr.cmd, rr.sha, rr.err, raw.out FROM run_raw rr
		LEFT JOIN raw ON raw.sha = rr.sha WHERE rr.run_id = ? ORDER BY rr.rowid`, id)
	if err != nil {
		return nil, err
	}
	out := map[string]diffRaw{}
	seen := map[string]int{}
	for _, r := range rows {
		cmd := store.Str(r["cmd"])
		seen[cmd]++
		key := cmd
		if seen[cmd] > 1 {
			key += " #" + strconv.Itoa(seen[cmd])
		}
		out[key] = diffRaw{key, cmd, store.Str(r["sha"]), store.Str(r["out"]), store.Str(r["err"])}
	}
	return out, nil
}

// writeRawDiff prints a unified diff for every command whose output sha
// changed (a command run on one side only diffs against nothing).
func writeRawDiff(w io.Writer, a, b map[string]diffRaw, ida, idb int64) bool {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var sorted []string
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var sb strings.Builder
	for _, k := range sorted {
		xa, xb := a[k], b[k]
		if xa.err != xb.err {
			fmt.Fprintf(&sb, "~ %s: error %q → %q\n", k, xa.err, xb.err)
		}
		if xa.sha == xb.sha {
			continue
		}
		sb.WriteString(linediff.Unified(fmt.Sprintf("%s (run %d)", k, ida), fmt.Sprintf("%s (run %d)", k, idb),
			linediff.SplitLines(xa.out), linediff.SplitLines(xb.out), 3))
	}
	if sb.Len() == 0 {
		return false
	}
	fmt.Fprintln(w, "── raw")
	fmt.Fprint(w, termSafeLines(sb.String()))
	return true
}

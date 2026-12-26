package linediff

import (
	"fmt"
	"strings"
)

// A small line diff (Myers' O(ND) algorithm) for `history diff`: stdlib only,
// no shelling out to diff(1).

// lineOp is one step of an edit script: ' ' keep, '-' delete from a, '+'
// insert from b. A and B are the 0-based positions in a and b before the step.
type lineOp struct {
	Kind byte
	Text string
	A, B int
}

// maxEdits bounds Myers' trace memory (O(D²)); past it the middle is
// reported as a whole replacement, still a correct (if not minimal) script.
var maxEdits = 2000

func SplitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// diffLines returns a shortest edit script turning a into b, deletions before
// insertions within each changed block.
func diffLines(a, b []string) []lineOp {
	// common prefix and suffix are cheap and usually most of the output
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	var ops []lineOp
	for i := 0; i < pre; i++ {
		ops = append(ops, lineOp{' ', a[i], i, i})
	}
	for _, o := range myers(a[pre:len(a)-suf], b[pre:len(b)-suf]) {
		o.A += pre
		o.B += pre
		ops = append(ops, o)
	}
	for i := suf; i > 0; i-- {
		ops = append(ops, lineOp{' ', a[len(a)-i], len(a) - i, len(b) - i})
	}
	return deletesFirst(ops)
}

func myers(a, b []string) []lineOp {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	max := n + m
	if max > 2*maxEdits {
		max = 2 * maxEdits
	}
	off := max + 1
	v := make([]int, 2*max+3)
	var trace [][]int // trace[d] = v as it stood before step d, for k in [-d, d]
	found := -1
	for d := 0; d <= max && found < 0; d++ {
		snap := make([]int, 2*d+3)
		copy(snap, v[off-d-1:off+d+2])
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1] // down: insert
			} else {
				x = v[off+k-1] + 1 // right: delete
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = d
				break
			}
		}
	}
	if found < 0 { // too different: replace wholesale
		var ops []lineOp
		for i, s := range a {
			ops = append(ops, lineOp{'-', s, i, 0})
		}
		for j, s := range b {
			ops = append(ops, lineOp{'+', s, n, j})
		}
		return ops
	}
	// walk back from (n, m), collecting the script in reverse
	var rev []lineOp
	x, y := n, m
	for d := found; d >= 0; d-- {
		vd := trace[d]
		at := func(k int) int { return vd[k+d+1] }
		k := x - y
		var pk int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := 0
		if d > 0 {
			px = at(pk)
		}
		py := px - pk
		for x > px && y > py && x > 0 && y > 0 {
			x--
			y--
			rev = append(rev, lineOp{' ', a[x], x, y})
		}
		if d > 0 {
			if x == px {
				y--
				rev = append(rev, lineOp{'+', b[y], x, y})
			} else {
				x--
				rev = append(rev, lineOp{'-', a[x], x, y})
			}
		}
	}
	ops := make([]lineOp, len(rev))
	for i, o := range rev {
		ops[len(rev)-1-i] = o
	}
	return ops
}

// deletesFirst orders each run of changes as all '-' then all '+', the
// conventional Unified-diff reading, renumbering positions to match.
func deletesFirst(ops []lineOp) []lineOp {
	out := make([]lineOp, 0, len(ops))
	for i := 0; i < len(ops); {
		if ops[i].Kind == ' ' {
			out = append(out, ops[i])
			i++
			continue
		}
		j := i
		for j < len(ops) && ops[j].Kind != ' ' {
			j++
		}
		a0, b0 := ops[i].A, ops[i].B
		na := 0
		for _, o := range ops[i:j] {
			if o.Kind == '-' {
				out = append(out, lineOp{'-', o.Text, a0 + na, b0})
				na++
			}
		}
		nb := 0
		for _, o := range ops[i:j] {
			if o.Kind == '+' {
				out = append(out, lineOp{'+', o.Text, a0 + na, b0 + nb})
				nb++
			}
		}
		i = j
	}
	return out
}

// unified renders a unified diff with ctx lines of context; "" if a == b.
func Unified(nameA, nameB string, a, b []string, ctx int) string {
	ops := diffLines(a, b)
	var changes []int
	for i, o := range ops {
		if o.Kind != ' ' {
			changes = append(changes, i)
		}
	}
	if len(changes) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", nameA, nameB)
	for c := 0; c < len(changes); {
		start := max(changes[c]-ctx, 0)
		end := changes[c] // last change in this hunk
		c++
		for c < len(changes) && changes[c]-end <= 2*ctx+1 {
			end = changes[c]
			c++
		}
		stop := min(end+ctx+1, len(ops))
		h := ops[start:stop]
		na, nb := 0, 0
		for _, o := range h {
			if o.Kind != '+' {
				na++
			}
			if o.Kind != '-' {
				nb++
			}
		}
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n", hunkRange(h[0].A, na), hunkRange(h[0].B, nb))
		for _, o := range h {
			sb.WriteByte(o.Kind)
			sb.WriteString(o.Text)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// hunkRange is "start,len" with GNU's convention: 1-based, and an empty range
// names the line before it.
func hunkRange(pos, n int) string {
	if n == 0 {
		return fmt.Sprintf("%d,0", pos)
	}
	return fmt.Sprintf("%d,%d", pos+1, n)
}

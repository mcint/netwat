---
question: "What is the meta-structure of concise, composable CLI and configuration languages (append a token rather than write long include/exclude commands), and what should netcheck's selection, layering, profile and tier design borrow?"
date: 2026-12-10
kind: full-report
tldr: "Good terse CLIs reuse a small algebra: selection over a product of dimensions, refinement (AND), alternation (OR within a dimension), ordering/ranges, escalation, layering (precedence), and tiers (depth). The best keep these on separate syntactic axes and can always print the expansion with provenance. The surprising ones overload one sigil across two axes, or have no way to say 'unset'. 'tuliplang' most likely means jneen's Tulip, a REPL-oriented functional language with a left-to-right `>` chain and `-flag` record words; it is shell-flavoured, but not described as concatenative."
---

# The meta-structure of concise, composable CLI and config languages

This was produced by a research subagent for the v0.6.2 revision. It is meant to be revisited as the grammar evolves: the **symmetry checklist** (§5) and the **invitation** questions (§6) are the parts to run against every new flag or word.

## 0. "tuliplang"

No language is published under that exact name. The closest confirmed match is **Tulip** by jneen ([design post](https://jneen.ca/posts/2015-07-29-tulip-language-updated); [Strange Loop 2016](https://thestrangeloop.com/2016/tulip-a-language-for-humans.html)). It aims at "the intersection of repl tools (bash, zsh, ex) and scripting languages". Its features:
- functions are auto-curried;
- the left-to-right `>` chain (`3 > add 5`) uses a `-` placeholder to choose the argument slot;
- `.tag` words build tagged values;
- `-flag: value` words merge into a record;
- laziness is opt-in with `~`.

The post doesn't call it concatenative. The same author co-wrote **Magritte**, a pipe-based shell language ([paper](https://prg.is.titech.ac.jp/papers/pdf/morevms2019shell.pdf)). Two ideas carry over to netcheck: a **left-to-right "then" reading**, and **flags as record fields that merge**, which is what layering is.

## 1. Concatenative languages and their CLI echoes

In a [concatenative language](https://en.wikipedia.org/wiki/Concatenative_programming_language), placing two expressions side by side composes them, so appending a word *is* a program edit.

- **Forth:** minimal syntax and easy extension. The stack effect is invisible, so errors surface far from their cause, and `( a b -- c )` comments act as a hand-written type system.
- **Joy:** quoted programs as values. Point-free composition is algebraic.
- **Factor** ([site](https://factorcode.org/)): stack effects are *checked*, which is what makes concatenation livable. For netcheck, the equivalent is showing what each token adds or removes.
- **Unix pipelines:** strangers compose. The text is untyped and errors appear downstream (hence `pipefail`).
- **jq** ([manual](https://jqlang.org/manual/)): `|` composes and `,` alternates. `?` swallows errors, which makes "error" and "empty" look alike.
- **Tcl** ([dodekalogue](https://www.tcl-lang.org/man/tcl/TclCmd/Tcl.htm)): everything is a command, so a DSL is just more commands. The cost is a heavy quoting load.
- **PowerShell** ([pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)) and **Nushell** ([pipelines](https://www.nushell.sh/book/pipelines.html)): structured pipelines whose refine, project and sort verbs are distinct and orthogonal.

**Distilled:** concatenation buys edit-by-append and local reasoning, and costs error locality and visibility of accumulated state. The cure is always to *print the state after each word*.

## 2. Suffixes and modifiers as operators

- **`?` and `!`:** Rust's `?` propagates failure, while jq's `?` swallows it, so the same glyph means opposite things. In git refspecs, `+` means force.
- **`+` / `-` toggles:**
  - chmod `u+x,g-w` is who × op × what.
  - Bash `set -o`/`+o` inverts the intuition (a known least-surprise failure).
  - rsync `+`/`-` filters are **first-match-wins**, so their order carries meaning.
  - netcheck's `dns+` (escalate) is fine as long as `+` never also means "include".
- **`--no-`:** a mechanical negation for every boolean, with last-wins between flags.
- **kubectl selectors** ([labels](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/)): `,` is AND, and `in (a,b)` is OR. Refinement and alternation get distinct syntax, which is the model to copy.
- **find** ([man](https://man7.org/linux/man-pages/man1/find.1.html)): juxtaposition means `-and`, and tests and actions share one namespace, so **order is semantic** (`-delete` placed early is the classic disaster). It is the canonical case of conflating selection with action.
- **pcap-filter** ([man](https://www.tcpdump.org/manpages/pcap-filter.7.html)): qualifier stacks (type, dir, proto). `ip` and `ip6` are both first-class, which is the v4/v6 symmetry we want.
- **git revisions and jj revsets** ([git](https://git-scm.com/docs/gitrevisions), [jj](https://docs.jj-vcs.dev/latest/revsets/)):
  - git's `A..B` excludes A, and `...` means different things in `log` and in `diff`.
  - jj separates the meanings: `x::y` is inclusive, `x..y` is a difference, `& | ~` are set operators, `none()` is the empty set, and `present(x)` turns a missing revision into empty.
  - **netcheck's ranges are over a total order (the phases), so they are intervals.** Define both ends as inclusive, state that once, accept `..` for all, and echo the expansion at `-v`. If set difference is ever needed, give it its own operator.
- **systemd drop-ins** ([unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)): configuration is concatenated as files, and an *empty assignment resets a list*. `systemctl cat` and `systemd-delta` show the result.

## 3. Layered configuration

- **12-factor** ([config](https://12factor.net/config)): config lives in the environment, and the factor warns against named bundles. netcheck's profiles therefore need provenance (§4).
- **git config** ([docs](https://git-scm.com/docs/git-config)): scopes from system through `-c`, last wins. `includeIf` does conditional layering, and `--show-origin --show-scope` is the gold standard for provenance. An empty value resets a list.
- **ssh_config** ([man](https://man.openbsd.org/ssh_config)) is **first-match-wins**, and `ssh -G` prints the result. **CSS** is last-and-most-specific wins.
  - First-match suits guard lists (firewalls, rsync, ssh).
  - Last-match suits appending refinements, which is the concatenative ideal and netcheck's choice.
  - Mixing the two without labelling which applies where is how designs go wrong.
- **Nix overlays and modules** ([overlays](https://nixos.org/manual/nixpkgs/stable/#chap-overlays), [modules](https://nixos.org/manual/nixos/stable/#sec-writing-modules)): layers can read `prev` and `final`. Merging is typed: lists concatenate, attribute sets merge, and scalars conflict unless given priorities (`mkDefault` < plain < `mkForce`).
- **Kustomize** ([reference](https://kubectl.docs.kubernetes.io/references/kustomize/)): `$patch: delete` makes deletion first-class.
- **Cargo profiles** ([profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)): `inherits`, with single inheritance.
- **direnv** ([site](https://direnv.net/)): env layering scoped to a path, behind an `allow` trust gate.
- **Tri-state:** "on and off at every layer" needs *unset*, *true* and *false*. Tools spell unset as absence, an empty assignment, a sentinel (`inherit`), or a priority wrapper. For env vars, `NETCHECK_X=` (empty) must mean either unset or false: document which, and never both. Lists need replace / append / remove.

## 4. Profiles and presets

- **nmap `-T0..-T5`** ([timing](https://nmap.org/book/performance-timing-templates.html)): an ordered, named bundle on one axis. Its contents are documented, and explicit knobs override it.
- **x264/ffmpeg** ([H.264](https://trac.ffmpeg.org/wiki/Encode/H.264)): `-preset` (speed), `-tune` (content) and `-crf` (quality) are three orthogonal axes with three words. This is the model for preset orthogonality.
- **tuned** ([tuned.conf(5)](https://man.archlinux.org/man/tuned.conf.5.en)): `include=` and `replace=`. Merging several profiles at runtime can revert the first.
- **What keeps presets predictable:**
  1. A preset is only sugar and expands fully into ordinary settings.
  2. Inheritance is single (or explicitly ordered) and cycle-checked.
  3. The expansion is printable, with provenance (`--print-config`, compare `ssh -G` and `git config --show-origin`).
  4. Each preset acts on **one axis**. netcheck's quick versus `check` is a depth tier.

## 5. The recurring algebra

| Operation | Meaning | Good spellings | netcheck |
|---|---|---|---|
| Selection | a subset of a product of dimensions | pcap qualifiers, kubectl keys | `dns`, `dns:cf`, `:quad9` |
| Refinement | AND, narrowing | kubectl `,`, `:` qualifiers | `dns:cf` |
| Alternation | OR within one dimension | kubectl `in (a,b)`, jq `,` | `(A,AAAA)`, `(cf,quad9)` |
| Ordering / ranges | intervals over a total order | jj `::`, Rust `..=` | `..pub`, `net..` |
| Escalation | on failure, go deeper | (rare; nearest is jq `//`, make prerequisites) | `dns+` |
| Layering | precedence across sources | git scopes, Nix priorities | built-in < file < env < flag |
| Tiers | depth on an ordered scale | `-v..-vvv`, nmap `-T`, x264 presets | `-v..-vvv`, quick/`check` |

- **Kept orthogonal:** kubectl separates `,` from `in`; x264 gives each axis its own word; jj gives each operator its own glyph; pcap keeps qualifiers apart from logic.
- **Conflated:**
  - find mixes selection with action;
  - git's `...` changes meaning between commands;
  - bash `set -o`/`+o` inverts the sign;
  - tuned's multi-profile merge can undo a preset;
  - jq's `?` merges error with empty.

**Symmetry checklist** for every new flag or word:
1. **Dual.** Does it have its partner? (v4/v6, `..x`/`x..`, `--x`/`--no-x`, quick/`check`.) If the partner makes no sense, write down why.
2. **Negation.** Can every layer say "off" as well as "on"? Is *unset* spelled differently from *false*?
3. **Canonical spelling.** Is there one normal form that `--print-config` emits and the parser accepts back?
4. **Axis.** Which single dimension does it act on? If it acts on two, it should be two words.
5. **Provenance.** Does `-vv` or `--print-config` show which layer set it, and through which profile chain?
6. **Empty outcome.** When nothing matches, is that an explicit result, distinct from "selected and passed"?
7. **Composition law.** Does it commute across axes, and is it idempotent within one? Is last-wins defined?
8. **Spawn effect.** Does it change *what runs* (filters) or *what is shown* (verbosity)? Never both.

## 6. Invitation: questions to keep asking

- If I append one token to any valid command, can a reader predict the new behaviour without reading the rest of the line?
- For each dimension (phase, provider, family, record type, depth, verbosity), what single sigil addresses it, and is that sigil used for anything else?
- What is the full product of dimensions, and which cells are deliberately empty?
- Does every family word have its twin (`v4`/`v6`, `A`/`AAAA`, `udp`/`tcp`, `dot`/`doh`), and are both treated the same by default?
- Can every layer turn every boolean both on and off? How does each layer say "no opinion"?
- Is the range syntax inclusive at both ends, and is the expansion echoed?
- Do `+` (escalate) and any future include/exclude marks compete for the same glyph?
- Can `--print-config` show the `extends` chain for every resolved value?
- Is quick versus `check` a pure tier, or does it smuggle in selection changes?
- Can a reader tell apart *selection empty*, *filtered before spawning*, and *ran and found nothing* at the default verbosity?
- Is there a canonical form we can print, parse back and diff?
- Where are we first-match and where last-match, and is it stated?
- Which order is *deep* (phase order follows real network layering) and which is incidental (argument order)? Only deep order should carry meaning.

## Patterns to watch for

- One glyph, one meaning, everywhere (`+`, `?`, `..`, `:`).
- Ranges over a total order are intervals; state inclusivity once and echo the expansion.
- Every boolean has `--x`/`--no-x`, plus a tri-state at each layer (unset ≠ false).
- Lists need replace / append / remove, not just set.
- Last-match-wins for refinement; first-match only for guard lists, and labelled.
- Presets expand fully into ordinary settings.
- Single, explicit inheritance with cycle detection.
- Provenance on demand: the value plus its source chain.
- A canonical form that round-trips through print and parse.
- "Nothing matched" is an explicit outcome, never silence.
- Separate *what is spawned* from *what is shown*.
- Refinement and alternation get distinct syntax.
- Dual words come in pairs; a missing twin needs a written reason.
- Tiers sit on one ordered axis; orthogonal concerns get their own word.
- Juxtaposed words commute across axes and are idempotent within one; order-sensitivity must be deliberate.

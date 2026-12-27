---
title: netwat — agent orientation
date: 2026-12-10
kind: guide
tldr: Never-wait network triage CLI (Go, stdlib-only, macOS first). Contract is docs/specs/cli.md; private notes are in .intent/. jj colocated with git; Conventional Commits; spec before or with code; tests with every feature.
---

# netwat

Never-wait network triage: every probe runs concurrently with a hard cap, rows stream, a verdict names the likely layer and the next step. macOS primary, Linux/WSL2 secondary. Successor to the user's zsh `~/.config/shell/netcheck.sh` (its output order is the reference default).

## Read first

- `docs/specs/cli.md`: the CLI contract, as a Cartesian spec: top-level defaults plus per-command `Contrast:` lines. A deviation without a Contrast line is a spec bug.
- `docs/refs/diagnosis-model.md`: layers, symptoms and the B0–B6 blast tags. The origin story and early backlog are private, in `.intent/refs/`.
- `docs/meta/growth.md`: why the code is split the way it is, and when a part becomes its own `netwat-<name>` binary.

## Build / test

```sh
go vet ./... && go test ./...
go build -o ~/bin/netwat ./cmd/netwat
```

The parser fixtures are hand-written. Real macOS captures go in `internal/app/testdata/`, with MACs and public IPs scrubbed.

## Rules

1. **Never wait.** A new probe must not block another probe or extend the run past its cap. Ordering is a printer concern (reorder buffer), never a probe concern.
2. **Stdlib-only core.** Anything heavy is a `netwat-<cmd>` plugin speaking JSONL (JSON Lines). Don't use the Go `plugin` package.
3. **Narrow first.** Any fix is dry-run by default and carries a blast tag B0–B6 (`docs/refs/diagnosis-model.md`). Probes have a footprint too: be gentle with LAN DNS.
4. **Spec → test → code.** A user-visible change edits `docs/specs/cli.md` in the same commit or an earlier one. Parser changes ship with fixtures.
5. **Commits:** Conventional with a scope (`feat(dns,print): …`), small, each passing vet and test.
6. **Grammar and symmetry:** run the symmetry checklist (`docs/research/2026-12-10-cli-meta-structure.md` §5) on every new word or flag: does it have a dual, a negation, a canonical spelling, a single axis, provenance, an explicit empty outcome? Selection syntax follows `docs/research/2026-12-10-urn-scoping.md`: one sigil per edge kind, and shell-safe common paths.
7. **Versioning:** bump `baseVersion` in `internal/app/version.go` with every landed change, at least the patch. Builds append `+<rev>[.dirty]` automatically. `-ldflags "-X main.devN=$(git rev-list --count HEAD)"` adds `.devN`.
8. **Stored text is hostile:** history keeps network text raw. Read it with `Row.Str` or `Row.Lines`, which are safe to print. `Row.RawUnsafeToPrint` is for parsing and for keys only, and each use is listed in `raw_reads_test.go` with a reason. Text that never went through a `Row` (live results, decoded JSON) goes through `termsafe` before printing.

## VCS

The repo is jj colocated with git. Use `jj commit <paths> -m …` to land well-scoped changes. `origin` is `github.com/mcint/netwat`; only `main` and topic branches go there.

- **jj vs git norms:** `docs/refs/jj-vs-git.md`. Bookmarks don't auto-advance; move `main` with `jj bookmark set main -r @-`.
- **Private intent** lives in `.intent/` (excluded via `.git/info/exclude`, never tracked or pushed). Read it for context. Don't copy its content into tracked files.

## Collaboration

- **Questions:** ask as a numbered list, each item a **bold keyword** and a one-line gloss, ending with "n. **other**".
- **Acronyms:** expand them on first use.
- **Markdown:** don't hard-wrap.
- **Diagrams:** static, left-to-right infrastructure layouts.

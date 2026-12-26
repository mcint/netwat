---
title: From script to multi-component CLI
date: 2026-12-26
kind: meta-spec
status: stage 3 reached; stage 4 partly
tldr: >
  netcheck has gone from a zsh script to a flat Go CLI to a multi-package
  build. Each move was made when a specific pressure showed up, not on a
  schedule. This records the pressures, what each stage cost, and the tests
  for moving to separately deployed components.
---

# From script to multi-component CLI

## The stages

| stage | shape | what forced the next one |
|---|---|---|
| 1. script | one zsh file: run a command, print it, move on | sequential, so one dead server stalls everything; output can't be compared between runs |
| 2. flat CLI | one Go `package main` at the repo root | 50 source and test files in one namespace, and no way to add a second binary |
| 3. multi-package build | `cmd/netcheck` + `internal/*` | *(now)* |
| 4. components | several binaries, built and permitted separately, one front door | |

Measured on this repo, Go files and lines including tests:

| when | files | lines | what changed |
|---|---|---|---|
| 2026-12-10, first import | 7 | 1,629 | reach, dns, net |
| 2026-12-10, v0.5.7 | 53 | 8,592 | six phases, history, profiles, filters |
| 2026-12-26, v0.5.26 | 86 | 17,324 | places, location policy, config, packages, `lan` |

## Stage 2 to 3: what we learned

- **The flat package held up well.** Go's own guidance starts there, and nothing was blocked until about 50 files.
- **A dependency map beat intuition.** Listing which symbols each file used from the others showed four files with almost no ties to the rest: DNS wire format, line diff, OUI lookup and storage. Those became packages.
- **We didn't split the rest.** Phases, printer and verdict all share `Runner`, `Opts` and `Result`. Cutting there today would mean exporting most fields and gaining nothing. The next cut needs a small result package that both probes and printer import.
- **Do it as one mechanical commit.** The move was a type-checked rename with no behaviour change, so it can be reviewed by its tests.
- **What a move breaks is the packaging,** not the code: build paths, linker stamps (`-X main.devN`) and the single-file bundler.

## Stage 4: when something becomes its own component

A part becomes a separate `netcheck-<name>` executable when at least one of these is true:

1. **It needs a different permission.** The location helper is separate because macOS grants Location to a signed app. Keeping it apart means the terminal never needs that permission.
2. **It needs a heavy dependency or another language.** The core stays stdlib-only.
3. **It has a different lifetime.** A daemon can't share a binary built to finish at once.
4. **It's loud.** A port scanner should be a deliberate install.

Otherwise it's a subcommand. By that test:

| part | today | verdict |
|---|---|---|
| `where` | separate, Swift | stays separate (1, 2) |
| `lan` | subcommand | stays: it reads tables and history the core already has |
| port and service scan | not built | component (4) |
| speed test, mtr | not built | components (2, or slow by nature) |
| resolver daemon | parked | separate binary, perhaps a separate repo (3) |

**The contract between components** is git's: the front door finds `netcheck-<name>` and passes `NETCHECK_VERSION`, `NETCHECK_DB` and `NETCHECK_LOG_FILE`; results come back as JSON lines. Go components in this repo go in `cmd/netcheck-<name>` and share `internal/`.

**Still open:** how components are installed together, how a version mismatch is reported, and which hashes the front door should trust.

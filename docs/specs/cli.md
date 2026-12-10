---
title: netcheck — CLI contract (Cartesian)
date: 2026-12-10
kind: spec
status: draft (v0.6 slice; pending user review)
tldr: >
  Command = Phase × Selection × Order × Output × Record. Top-level defaults are
  stated once; each command lists only its Contrast lines. v0.6 adds: bash-order
  output by default (--order=arrival to stream), --order with a comma list of
  phases, --focus, grey right-hand hints, history logged by default (with raw
  command output, for diffs), probe profiles (quick default, --all), public-IP,
  wifi and gateway-identity rows, and interface filtering.
---

# netcheck — CLI contract

Method: a Cartesian-product spec (`~/dev-llm/ClaudeCollab/methods/seed.md` §1), in the single-doc variant. The defaults below apply to every command. A command section lists only its **Contrast:** lines against them. No Contrast line means the defaults apply. A deviation in code without a declared Contrast is a spec bug: fix one or the other in the same commit.

## Axes

| axis | values |
|---|---|
| **Phase** | `reach` · `pub` · `net` · `wifi` · `dns` (plugins add more) |
| **Selection** | profile (`quick`, `all`, user-defined) × targets × interfaces |
| **Order** | `phase` (fixed, in a given phase list) · `arrival` (as probes return) |
| **Output** | `tty` (rows, colour, hints) · `plain` · `json` (JSONL) |
| **Record** | `log` (on) · `nolog` |

## Top-level defaults

### Phase

Phase order is `reach,pub,net,wifi,dns`. It extends the bash order (global IPs → routes → DNS), and `pub` and `wifi` are new.

| phase | rows | bash ancestor |
|---|---|---|
| `reach` | ICMP and TCP:443 per target and family, gateway ping, captive portal | `fping 1.1`, `fping 2606:4700:4700::1111` |
| `pub` | public IPv4 and IPv6 as seen from outside | — |
| `net` | interfaces, routes (`route get` default / 1.0.0.1 / tailnet), gateway (IP, MAC, name), DHCP offer, ARP/NDP (Neighbor Discovery Protocol) neighbours | `route -n get …` |
| `wifi` | SSID, BSSID, band/channel/width, PHY mode, RSSI/noise, tx rate, security | `wdutil info` |
| `dns` | system path vs direct queries per resolver class, NXDOMAIN canary | `scutil --dns` |

### Selection

- **Profile:** `quick` by default.
  - **Targets:** one primary and one diverse secondary per family: Quad9 and Cloudflare on v4, Quad9 on v6.
  - **DNS:** system plus one public resolver plus every LAN, tailnet and stub resolver.
  - **Probe footprint** is a design input. Fewer destinations, no TLS (Transport Layer Security) where a plain probe answers the question, and no repeated hits on LAN DNS.
- **`-a, --all`:** profile `all`, which covers every built-in target and public resolver (the v0.5 set and more).
- **`-p, --profile NAME`:** a named profile from `~/.config/netcheck/profiles.json`, with per-phase targets, probes, names and resolvers. A profile file always overrides built-ins of the same name.
  - The file is JSON (JavaScript Object Notation), because the core is stdlib-only.
  - Precedence: built-in < config < env (`NETCHECK_PROFILE`) < CLI.
- **Interfaces:** rows cover the default-route interface(s) (normally `en0`), any other interface carrying a default route, and the tailnet `utun`. `-i, --iface LIST` overrides this (globs allowed, e.g. `en*,utun*`). `-v` shows all interfaces.

### Order

- **Default `phase`:** rows print in phase order, and in a fixed row order within each phase (target order, then family). Probes still all start at once.
  - A reorder buffer releases a phase as soon as it and every earlier phase are complete.
  - Phases that are still pending are flushed as-is at the cap or on Ctrl-C.
- **`--order=arrival`** (alias `-S`): each row prints the moment its probe returns. This was the v0.5 behaviour.
- **`--order=dns,reach`:** a comma list sets the phase order, and implies `--only` for exactly those phases.
- **`--only=LIST`:** runs only the listed phases, in default order. The bare phase commands (`reach`, `dns`, …) are `--only=<phase>`.
- **`--focus=PHASE`:** runs everything but prints each other phase as one summary line. The focus phase prints in full and is placed last, next to the verdict.

### Output

- **`tty`** (a terminal):
  - Each row is one line: mark, phase, name, ms, detail.
  - **Hints:** a grey right-aligned `# <command>` names the macOS command that inspects that row deeper, e.g. `# dig @9.9.9.9 example.com`, `# arp -an`, `# ipconfig getsummary en0`. A hint is dropped when it would wrap. `--no-hints` turns hints off. `--explain` prints each hint on its own line under its row instead, for copy and paste.
  - **IP colouring:** addresses are tinted by range, one hue family for private ranges, with brightness growing with range size: 10/8 > 172.16/12 > 192.168/16. Separate hues mark CGNAT/tailnet 100.64/10, link-local 169.254/16 and fe80::/10, ULA (Unique Local Address) fc00::/7, loopback, and public. `--no-color` and `NO_COLOR` are honoured.
- **`plain`:** the tty layout with no colour and no hints. It is chosen automatically when stdout isn't a TTY.
- **`json`** (`--json`): one JSONL `result` record per row, then a `summary` record. Hints go in a `cmd` field. Order follows the Order axis.
- **Footer:** chips, notes, the log path, and the exit code: 0 ok, 1 warn, 2 broken, 3 usage.

### Record

- **History is logged by default.** `--no-log` or `NETCHECK_LOG=0` turns it off.
- **Run record:** one JSONL line per run in `$XDG_STATE_HOME/netcheck/runs.jsonl`, carrying rows, the verdict, `netid` (gateway MAC, falling back to the gateway IP), the profile and the duration.
- **Raw capture:** the stdout of every external command run (`route`, `arp -an`, `ndp -an`, `ipconfig getpacket`, `scutil --dns`/`--nwi`, `system_profiler SPAirPortDataType -json`, …) is kept as a content-addressed blob in `…/netcheck/raw/<sha256>`, and the run record maps each command to its sha. Unchanged output costs nothing, and diffs between runs are cheap.
- **Collect more by default:** when a command has run anyway, keep its whole output, e.g. the full neighbour table and not only the gateway's line.

## Commands

### `check` (default; bare `netcheck` ≡ `netcheck check`)

Defaults apply in full.

### `reach` · `pub` · `net` (alias `info`) · `wifi` · `dns`

Contrast: `--only=<phase>`. The verdict is restricted to that phase's chips.

### `pub`

Contrast (Selection): the default method is DNS-based, a single UDP query with no TLS:
- `whoami.cloudflare` TXT CH (chaos class) @1.1.1.1
- `myip.opendns.com` A/AAAA @resolver1.opendns.com

`--all` adds an HTTPS echo service as a cross-check. A disagreement between methods is a warning, since it suggests a proxy or a split path.

### `net`: gateway identity

Contrast (Selection): gateway rows add the gateway's **self-advertised name**, from the first source that answers within the cap:
- PTR via the LAN resolver
- mDNS reverse lookup (`dns-sd -q <rev>.in-addr.arpa PTR`)
- DHCP option 12/15 from the offer

The rows also add the MAC OUI (Organizationally Unique Identifier) vendor when it is known offline.

The own-interface row shows its MAC and whether the MAC is locally administered (private or rotated), which you can tell from the U/L bit.

### `wifi`

Contrast (Selection): the sources are, in order:
- `ipconfig getsummary en0`
- `system_profiler SPAirPortDataType -json`
- `wdutil info`, only with `--sudo`, never prompting by default

SSID and BSSID may come back redacted unless the terminal has Location Services permission. The row then says `redacted (needs Location)`, not blank.

Contrast (Output): one compact row in the default view. `-v` gives one row per field.

### `history [-n N] [--by-net]`

Contrast (Record): read-only, and never logged.

### `history diff [A] [B]`

Defaults are the last two runs. Contrast (Output): a per-phase diff of rows, plus a unified diff of the raw blobs that changed (e.g. a new ARP neighbour or a changed DNS resolver order). `-n` selects runs by index.

### `where` (plugin `netcheck-where`)

Contrast: an external plugin, because there is no stock macOS CLI for CoreLocation. It wraps `CoreLocationCLI` if present, otherwise it reports a skip. Its output is a `where` row, logged with the run.

## Status

| feature | status |
|---|---|
| phases reach/net/dns, profile ≈ `all`, arrival order, JSONL, opt-in log | done (v0.5) |
| `--order` phase default + list, `--only`, `--focus` | spec |
| hints / `--explain` | spec |
| `quick` profile default, `--all`, `profiles.json` | spec |
| `pub` (DNS-based) | spec |
| log-by-default, raw blobs, `history diff` | spec |
| gateway name, OUI, own MAC U/L bit, full neighbour table | spec |
| `wifi` | spec |
| interface filter `-i` | spec |
| IP range tinting | concept |
| `netcheck-where` | concept |

## Open questions

1. **quick-vs-default:** is `--quick` a separate, even smaller tier (the bash equivalent: `fping 1.1` v4/v6, `route get`, `scutil --dns`, with no lookups), or is `quick` just the default profile?
2. **focus-shape:** should `--focus` render the other phases as one-liners (as specced), or skip running them?
3. **ns-swap:** "nameserver swapping": does it mean probing alternatives (`--server`, which exists), or switching the system resolvers (`networksetup -setdnsservers`, a B4 fix, dry-run by default)?
4. **phase-order:** do `pub` and `wifi` belong where they are in `reach,pub,net,wifi,dns`?
5. **raw-retention:** should the raw blob store be capped by size or by age? It grows only on change.
6. **other:** add or modify anything.

---
title: netcheck — CLI contract (Cartesian)
date: 2026-12-10
kind: spec
status: draft v2 (v0.6 slice; decisions from review 2026-12-10 folded in)
tldr: >
  Command = Phase × Selection × Order × Output × Record. Defaults are stated
  once; each command lists only its Contrast lines. Bare `netcheck` runs the
  quick profile over all phases in order reach,dns,pub,net,wifi,arp. `check`
  runs the long profile. Phases can be selected singly, as a list, or as a
  range (`..pub`, `net..`), and implicit dependencies run silently. -v/-vv/-vvv
  are verbosity tiers. History goes to SQLite by default, with on/off settable
  at every config layer.
---

# netcheck — CLI contract

Method: a Cartesian-product spec (`~/dev-llm/ClaudeCollab/methods/seed.md` §1), in the single-doc variant. The defaults below apply to every command. A command section lists only its **Contrast:** lines against them. No Contrast line means the defaults apply. A deviation in code without a declared Contrast is a spec bug: fix one or the other in the same commit.

## Axes

| axis | values |
|---|---|
| **Phase** | `reach` · `dns` · `pub` · `net` · `wifi` · `arp` (plugins add more) |
| **Selection** | phase set × profile (`quick`, `all`, named) × interfaces × verbosity |
| **Order** | `phase` (fixed) · `arrival` (as probes return) |
| **Output** | `tty` (rows, colour, hints, focus) · `plain` · `json` (JSONL) |
| **Record** | log on · log off |

## Configuration layers

`built-in < config file < env < flag`. Every setting can be turned both **on and off** at every layer: a later layer always wins, whichever way it points.

| layer | form | example |
|---|---|---|
| built-in | — | `log` on, profile `quick`, `quiet` off |
| config | `~/.config/netcheck/config.json` (`$XDG_CONFIG_HOME`) | `{"log": false, "profile": "all", "profiles": {…}}` |
| env | `NETCHECK_<KEY>` | `NETCHECK_LOG=0`, `NETCHECK_PROFILE=all` |
| flag | `--<key>` / `--no-<key>` | `--log`, `--no-log`, `--profile=quick` |

`-vv` prints which layer set each effective value, and so does `netcheck config`.

- **One table:** every key works in every layer. `--json`, `--place` and `+NAME` are the exceptions: they describe one call, not a preference.
- **Keys:** `profile`, `timeout`, `family` (`-4`/`-6`), `name`, `server`, `tcp`, `escalate`, `where`, `log`, `order`, `verbose`, `hints`, `explain`, `quiet`, `color`, `focus`, `iface`.
- **Mistakes are loud:** a value that can't be read is a usage error (exit 3) that names its layer. An unknown key in the file is reported on stderr and ignored, so an older netcheck can still read a newer file.
- **No opinion:** leave the key out, set it to `null`, or leave the variable empty.
- **Paths** have their own variables: `NETCHECK_DB`, `NETCHECK_OUI`, and `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`.

## Top-level defaults

### Phase

Phases run in this order: `reach,dns,pub,net,wifi,arp`.

| phase | rows | needs (implicit) |
|---|---|---|
| `reach` | ICMP and TCP:443 per target and family, gateway ping, captive portal | `net` (gateway) |
| `dns` | system path vs direct queries per resolver class, NXDOMAIN (nonexistent-domain) canary | `net` (DHCP servers, tailnet, stub) |
| `pub` | public IPv4 and IPv6 as seen from outside | — |
| `net` | interfaces (own MAC, and whether it's locally administered), routes (`route get` default / 1.0.0.1 / tailnet), DHCP offer, resolver config | — |
| `wifi` | SSID, BSSID, band/channel/width, PHY mode, RSSI/noise, tx rate, security | — |
| `arp` | the full ARP/NDP (Neighbor Discovery Protocol) neighbour table, and gateway identity (MAC, OUI vendor, advertised name) | `net` (gateway, interface) |

- **Implicit dependencies:** a phase's needs are gathered even when the needed phase isn't selected. They run silently, with no rows and no verdict chips. `net` gathering is local reads, taking tens of milliseconds. `-vv` shows which dependencies ran.

### Selection

**The phase set** is chosen by the first positional token when it parses as phases. Otherwise every phase runs.

| token | runs |
|---|---|
| *(none)* | every phase |
| `dns` | one phase |
| `reach,dns` | the listed phases, printed in canonical order |
| `..pub` | everything up to and including `pub` (`reach,dns,pub`) |
| `net..` | `net` and everything after it (`net,wifi,arp`) |
| `dns..net` | a closed range |

The remaining positionals are names to resolve (`netcheck dns github.com`). `--phases=TOKEN` is the flag form.

**Probe filters:** a selection part reads left to right, and each step narrows the scope of everything after it, as in a URN. Commas separate parts, and `+` ends a part.

```
selection = part *( "," part )
part      = [ phases ] [ "(" param *( "," param ) ")" ] *( ":" facet ) [ "+" ]
phases    = phase | phase ".." | ".." phase | phase ".." phase | ".."
facet     = word | "(" word *( "," word ) ")"      ; alternatives within ONE dimension
```

| facet word | dimension | matches |
|---|---|---|
| `quad9` `q9`, `cloudflare` `cf`, `google`, `opendns`, `ipify`, a captive endpoint name (`apple`, `firefox`, …) | provider | a target's or method's label |
| `v4`, `v6` (aliases `4`, `6`) | family | the row's family |
| `gw` `gateway`, `internet`, `system` `sys`, `public`, `lan`, `tailnet` `ts`, `stub`, `os`, `custom` | class | the row's class |
| `tcp`, `icmp`, `captive`, `lookup`, `canary` | kind | the row's kind |
| `udp`, `tcp`, `dot`, `doh` (dns only) | transport | how a dns query travels: plain DNS over UDP/53 or TCP/53, DNS-over-TLS on 853, DNS-over-HTTPS |
| an IP address | target | runs the phase against that address only, even one outside the profile (`reach:9.9.9.10`, `dns:192.168.1.1`) |
| a hostname (has a dot) | name | the name to resolve (`dns:github.com`). Same as a positional name |

- **Phase-scoped words:** the phase on the left decides what a word on the right means. `reach:tcp` is the TCP:443 reach probe (kind), and `dns:tcp` is DNS over TCP/53 (transport). A leading `:` applies each phase's own meaning.
- **Transports:**
  - **Default:** `udp`. `-tcp` is the same as adding `tcp`.
  - **`dot` and `doh`** query each selected public provider that offers them (Quad9 `dns.quad9.net`, Cloudflare `one.one.one.one` / `cloudflare-dns.com`, Google `dns.google`). They validate the server certificate against the provider's hostname, and DoH uses `application/dns-message` POST.
  - **Other resolvers:** LAN, tailnet, stub and system resolvers have no DoT/DoH endpoint, so under `dot`/`doh` they are not spawned, and the phase notes `no checks ran` if nothing is left.
  - **Rows:** the transport comes before the address, so a clipped name column never hides it: `quad9 9.9.9.9` (udp, implicit), `quad9 tcp 9.9.9.9`, `quad9 doh 9.9.9.9`, `quad9 dot 9.9.9.9 HTTPS` (typed). The target is `IP:853` / `IP:443` and the class `public`. The JSON field `transport` is `udp|tcp|dot|doh` on every direct query, and absent on the system path.
  - **Spawning:** direct queries run once per transport in play: `udp`, plus `tcp` under `-tcp`, plus the profile's (`all`: `dot`, `doh`), plus any transport a dns filter names. The filter then keeps what it asks for. The system path has no transport, so `dns:udp` drops it. Canaries are always UDP.
  - **`-tcp`** adds TCP/53 for every direct resolver (public, custom, LAN, tailnet, stub), in both families.
  - **Phase-scope errors:** a word known only in other phases is a usage error that names them: `reach has no "doh": it is a transport in dns`. This applies to ranges too (`..dns:doh`); a leading `:` just skips such phases.
  - **Endpoints:** DoT/DoH run only for the well-known provider IPs. Other addresses, including 9.9.9.10 (whose hostname differs), get none.
  - **Certificate failure:** a Fail, with `TLS: certificate for <cert name> not valid for <host>`, `… signed by unknown authority (issuer …)`, or `… expired or not yet valid`.
  - **Hints:**
    - DoT: `kdig +tls @IP name`.
    - DoH on macOS: `curl -s -H 'accept: application/dns-message' '<url>?dns=<base64url>' | xxd`, because the bundled dig 9.10 lacks `+https`.
    - DoH on Linux: `dig +https @<host> name`.
  - **Verdict:** public DNS failing over some transports but working over others is a note with exit 1 (`public DNS fails over dot, doh but works over udp — that transport is blocked or intercepted`). All public transports failing while the system path works is its own note.
  - **Footprint:** TLS handshakes are distinctive, so neither transport runs in `quick` unless asked. `all` adds `dot` and `doh` for the providers.
  - **Record types are not transports.** `'dns(HTTPS)'` asks for the HTTPS *record type* over the selected transport. `dns:doh` is the *transport*.
  - **Parked:** DANE (TLSA records for a DoT server, e.g. `_853._tcp.dns.quad9.net`).
- **Narrowing:** `:` narrows, so facets from different dimensions AND together: `dns:cf:v4` means Cloudflare over v4.
- **One dimension once:** a dimension appears at most once per part. A second word of the same dimension is a usage error that suggests the alternative form: `dns:cf:quad9` gives "cf and quad9 are both providers; write dns:(cf,quad9)". Targets and names count as dimensions too (`dns:9.9.9.9:1.1.1.1` suggests `dns:(9.9.9.9,1.1.1.1)`). The suggestion keeps the part's other facets and its `+`.
- **Alternatives:** `( … )` holds alternatives within one dimension: `dns:(cf,quad9)`, `reach:(v4,v6)`. Mixing dimensions inside one group is a usage error.
- **Phase parameters:** `phase( … )` directly after a single phase carries that phase's parameters. Today only `dns` takes them, as record types: `dns(A,AAAA,HTTPS)`, or `dns(HTTPS):cf`.
  - Known types are A, AAAA, HTTPS, SVCB, TXT, MX, NS, CNAME, SOA and CAA, case-insensitive. The default is `(A,AAAA)`.
  - Each type gets its own row per server. Through direct queries, every type is asked. The system path (getaddrinfo) resolves addresses only, so non-address types show there as a Skip: `system path resolves A/AAAA only`.
  - Parameters on a range or list (`..dns(A)`), with no phase (`(A)`), on a phase that takes none (`reach(A)`), or followed by anything but `:` (`dns(A)x`) are usage errors.
  - **Combining parts:** types are the union over all dns parts.
  - **Rows:** each typed row keeps kind `lookup` and its class, so the chips aggregate as before. The type is the last word of the row name (`quad9 9.9.9.9 HTTPS`) and the JSON `qtype` field.
  - **Answers:** a direct answer shows the first record in brief, with `+N` for the rest. NOERROR with no record of that type is OK (`no <TYPE> record`); NXDOMAIN and other rcodes Fail.
  - **Truncation:** a truncated UDP answer is retried over TCP. If that fails, the row reads `truncated, TCP <err>`.
  - **Hints and canaries:** hints become `dig @<server> <name> <TYPE>`, and canary rows stay a single address query.
  - **Quoting:** `(` is shell syntax. Unquoted, bash gives a syntax error and zsh reports `no matches found`, so tokens with parentheses must be quoted or escaped: `netcheck 'dns(A,HTTPS):cf'`. Help and examples privilege the forms that need no quoting, and mark the ones that do.
- **Family symmetry:** neither family is special in the syntax. Every place that takes `v4` takes `v6`, and every `4` has a `6`: `-4`/`-6` (mutually exclusive), `tcp4`/`tcp6` and `icmp4`/`icmp6` rows, `v4`/`v6` chips, and the `default v4`/`default v6` route rows.
- **Where filters apply:** they decide what is *spawned*, not just what is printed. Implicit dependencies are never filtered.
- **Errors:** an unknown word is a usage error (exit 3), and the message lists the known words.
- **No match:** a filter that matches nothing in a selected phase gives that phase the "no checks ran" note (see Verdict).
- **Leading `:`:** selects only the phases whose rows can carry the words. `:quad9` runs reach and dns; `:v4` runs reach, dns, pub and arp; `:gw` runs reach and arp.
- **Provider words add targets:** a provider word adds that provider's well-known targets for any family where the profile has none of them. So `dns:cf` under `quick` queries 1.1.1.1. `-4`/`-6` still apply to targets pulled in this way, but not to explicit IPs.
- **Missing dimension:** a probe that has no value in a filtered dimension doesn't match. `dns:v4` drops the system lookup, and `reach:v4` drops the captive probe.
- **IP overrides in dns:** an override keeps the class of a resolver it matches (lan, tailnet, stub, os). Otherwise it is `public` when it's well known, else `custom`.
- **IPv6 literals:** bracket them to separate them from following words (`dns:[2620:fe::fe]:v4`).
- **Empty words:** an empty word inside a token (`dns::cf`) is a usage error. A trailing `:` is ignored.

Background reading: `docs/research/2026-12-10-urn-scoping.md` (left-to-right scoping in identifiers) and `docs/research/2026-12-10-cli-meta-structure.md` (the selection, refinement, alternation and layering algebra).

**Command word after flags:** the command word may follow flags (`netcheck --no-log check dns`). Values of flags that take one (`-t 1s`, `--profile all`) are skipped, and `--` ends the search.

**Bare names:** `netcheck github.com` (a dotted name or an IP as the first word) runs the default check with that name, unless a `netcheck-github.com` plugin exists.

**Escalation:** a `+` suffix on a part (`dns+`, `arp:gw+`) runs the part first. If any of its rows fails, every phase *before* the part's first phase is then run, unfiltered, in a second pass. The verdict covers both passes. `escalate` is also a setting (`--escalate`, `NETCHECK_ESCALATE`, `"escalate": true`) that applies `+` to every part. It's off by default. The second pass prints under `── escalated: dns failed → reach`.
- **Trigger:** only Fail rows trigger it, not Warn or Skip.
- **What re-runs:** phases that ran only silently as dependencies (net) can run visibly in the second pass.
- **JSON:** under `--json`, the header is an `{"type":"escalate","failed":[…],"phases":[…]}` record.
- **History:** records the union of both passes' phases.
- **arp:** gateway rows are informational, so `arp:gw+` doesn't escalate.

**Profile:** `quick` by default (the env form is `NETCHECK_PROFILE`).

| profile | reach targets | public resolvers | `pub` methods |
|---|---|---|---|
| `quick` | Quad9 v4/v6 | Quad9 v4/v6 | Cloudflare, one per family |
| `all` | Quad9 9.9.9.9 and 149.112.112.112, Cloudflare, Google; v6 Quad9, Cloudflare, Google | the same set | every method, plus an HTTPS cross-check |
| named | from `config.json` `profiles.<name>` (schema below) | … | … |

- **Every profile includes:** the system resolver, and every LAN, tailnet and stub resolver.
- **One target by default:** redundant providers are noise when you are debugging, so `quick` asks one provider per family. Filters (`reach:cf`) or `all` reach the rest.
- **Captive portal:** one endpoint by default, the platform's own (macOS: `apple`). Probing a Linux distribution's endpoint from a Mac stands out, so other endpoints run only when asked (`reach:captive:firefox`), or from a profile (`"captive": ["apple", "firefox"]`).

  | name | URL | expects |
  |---|---|---|
  | `apple` | `http://captive.apple.com/hotspot-detect.html` | body contains `Success` |
  | `firefox` | `http://detectportal.firefox.com/canonical.html` | 200, body contains `success` |
  | `gnome` | `http://nmcheck.gnome.org/check_network_status.txt` | body `NetworkManager is online` |
  | `kde` | `http://networkcheck.kde.org/` | body `OK` |
  | `ubuntu` | `http://connectivity-check.ubuntu.com/` | 204 |
  | `fedora` | `http://fedoraproject.org/static/hotspot.txt` | body `OK` |
  | `arch` | `http://ping.archlinux.org/nm-check.txt` | body `NetworkManager is online` |
  | `android` | `http://connectivitycheck.gstatic.com/generate_204` | 204 |
  | `windows` | `http://www.msftconnecttest.com/connecttest.txt` | body `Microsoft Connect Test` |

  The platform default is `apple` on darwin. On Linux it is NetworkManager's configured `[connectivity] uri` if readable, else the `/etc/os-release` ID's endpoint, else `gnome`. On Windows it is `windows`.
- **Probe footprint** is a design input. Fewer destinations, no TLS (Transport Layer Security) where a plain probe answers the question, and no repeated hits on LAN DNS.

**Named profiles:** `{"extends": "quick", "reach": ["google=8.8.8.8", "1.1.1.1"], "dns": ["quad9=2620:fe::fe"]}`.
- **Keys:** all optional. Without `extends`, a profile starts empty. A config profile named `quick` or `all` that extends the same name extends the built-in.
- **Entries:** `[label=]ip`. They are appended to the base and deduped by IP. The family comes from the address. A well-known IP without a label gets its provider's name.
- **Usage errors (exit 3):** an unknown name, an unknown key, a bad IP, or an `extends` cycle.
- **`-4` / `-6`** (only that family; they are mutually exclusive) are applied once, when the profile is resolved.

**Interfaces:** rows cover the default-route interface(s), any other interface carrying a default route, the tailnet `utun`, and `en0` if it's up. `-v` shows every interface. `-i, --iface LIST` overrides both (globs via `path.Match`).

**Resolver classes:** `system`, `public` (from the profile), `lan` (DHCP-offered), `tailnet` (100.100.100.100, plus any resolv.conf entry in 100.64/10 or fd7a:115c:a1e0::/48), `stub` (loopback), `os` (other resolv.conf entries), `custom` (`--server`).

**Verbosity:**

| flag | adds |
|---|---|
| *(none)* | one row per probe; wifi in one compact row; arp shows only the gateway line |
| `-v` | all interfaces, scoped and mDNS resolvers, every DHCP option, one wifi row per field, the full neighbour table |
| `-vv` | per-probe stages: which source answered, the command run, which dependencies ran, and which config layer set each value |
| `-vvv` | every captured command as `$ cmd  (ms)`, with its output indented and dimmed, in one block after the rows and before the verdict |

### Order

- **Default `phase`:** rows print in phase order, and in a fixed row order within each phase. Probes still all start at once.
  - A reorder buffer releases a phase as soon as it and every earlier phase are complete.
  - Phases that are still pending are flushed as-is at the cap or on Ctrl-C.
- **`--order=arrival`** (alias `-S`): each row prints the moment its probe returns. This was the v0.5 behaviour.

### Output

- **`tty`** (a terminal):
  - Each row is one line: mark, phase, name, ms, detail.
  - **Width:** a row never wraps. On a narrow terminal the hint goes first, then the detail is clipped with `…` to fit.
  - **Hints:** a grey right-aligned `# <command>` names the macOS command that inspects that row deeper, e.g. `# dig @9.9.9.9 example.com`, `# arp -an`, `# ipconfig getsummary en0`. A hint is dropped when it would wrap. `--no-hints` turns hints off. **Quiet:** `quiet` is a setting (`-q` / `--quiet` / `--no-quiet`, `NETCHECK_QUIET`, `"quiet": true`) that hides hints. It's meant as a personal default, and an explicit `--hints` at a higher layer still shows them. `--explain` prints each hint on its own line under its row instead.
  - **`--focus=LIST`** highlights the listed phases (a bright header and bold rows). It changes nothing else: what runs, the order and the verdict stay the same.
  - **IP colouring** (concept): addresses are tinted by range, one hue family for private ranges, with brightness growing with range size. Separate hues mark CGNAT/tailnet, link-local, ULA (Unique Local Address), loopback and public.
- **`plain`:** the tty layout with no colour, hints or highlight. It is chosen automatically when stdout isn't a TTY. `NO_COLOR` is honoured.
  - Contrast: an explicit `--explain` still prints its lines in plain mode, even with `--no-hints`.
- **Terminal safety:** text that comes from the network (names, PTR records, DHCP domain, SSID, captured output) is escaped before it reaches tty or plain output. Control characters such as ESC and C1 CSI print as `\x1b`. JSON relies on its own escaping.
- **Row order within a phase:** by kind, then class (internet before gateway; system, public, lan, tailnet, stub, os, custom), then family (4 before 6), then name.
- **`json`** (`--json`): one JSONL `result` record per row (hints go in a `cmd` field), then a `summary` record.
- **Footer:** chips, notes, the history location, and the exit code: 0 ok, 1 warn, 2 broken, 3 usage.
- **Nothing ran is never "all good":**
  - With zero result rows, the verdict is a yellow `nothing ran — no checks selected or configured`, and the exit code is 1.
  - A selected phase that emitted no rows (because of a filter, or because it isn't built for this OS) adds the note `<phase>: no checks ran`, also exit 1.
- **Severity is symmetric across families:** a family with no route is a Skip. Only when *no* family has a route is that a Fail (`no default route`). The same rule applies to the `default v4` / `default v6` rows in `net`, which are always both shown.
- **No route is not broken:**
  - A probe whose family has no route (`no route to host`, `network is unreachable`) is a Skip: `no IPv6 route`, dim, not red.
  - A family whose rows are all skipped shows its chip as `–`.
  - The note `no IPv6 route (v4-only network)` doesn't raise the exit code. A v6 failure *with* a route stays red.
- **Chips:**
  - `v4 v6 gw portal`: reach
  - `dns-sys dns-pub dns-lan dns-ts nx`: dns
  - `dns-custom`: worst over explicitly named servers (`--server`, `dns:IP`); its note names the failing servers
  - `pub-v4 pub-v6`: best of each family
  - `pub-agree`: worst; a Warn means the methods disagree
  - `wifi`: worst
  - `gw-id`: worst over the arp gateway rows

### Record

- **History is on by default.** It's a setting, so it follows the configuration layers above (`"log"`, `NETCHECK_LOG`, `--log`/`--no-log`).
- **Store:** a single SQLite file at `$XDG_STATE_HOME/netcheck/history.db` (default `~/.local/state/netcheck/`), out of the way.
  - **`runs`:** time, `netid` (gateway MAC, falling back to the gateway IP), profile, phases, duration, verdict.
  - **`rows`:** one row per result.
  - **`raw`:** the stdout of every external command (`route`, `arp -an`, `ndp -an`, `ipconfig getpacket`, `scutil --dns`/`--nwi`, `system_profiler SPAirPortDataType -json`, …), content-addressed by sha256 so unchanged output is stored once.
- **Collect more:** when a command has run anyway, keep its whole output.
- **Own MAC:** each run records the MAC address of its default-route interface and whether it is locally administered (private or rotated). `history -by-net` lists the own MACs seen on each network, so MAC changes show up over time.
- **Retention:** generous, and nothing is pruned by default. The footer notes when the database passes 1 GiB. Log rotation comes later.
- **Migration:** v0.5 `runs.jsonl` is imported once, on first open.
- **Backends** (decided 2026-12-10: both):
  - **Default:** the `sqlite3` CLI (≥3.33 for `-json`; macOS bundles 3.43.2), run with `-safe -init /dev/null`, one transaction per run, and parameters bound by literal quoting. No Go dependencies. About 9.5ms per save.
  - **`-tags modernc`:** `modernc.org/sqlite` (pure Go, no cgo), pinned to v1.36.0 to keep the `go 1.22` floor. About 1.6ms per save, and +4–6MB on the binary.
  - **Shared:** both sit behind one three-method `store` interface and one test suite, and a db written by one backend reads with the other.
  - **Raw output** is stored as TEXT. NUL and invalid UTF-8 become U+FFFD.
  - **Raw in the file, safe on the way out:** names and output are kept as the network sent them, control characters included. Everything netcheck prints from history is escaped first. Reading the database yourself, with `sqlite3` for example, shows the raw text.
- **Location:** `$NETCHECK_DB` overrides the path. Plugins get both `NETCHECK_DB` and `NETCHECK_LOG_FILE`.

## Commands

### bare `netcheck`

Defaults apply in full: profile `quick`, every phase.

### `check`

Contrast (Selection): profile `all`. This is the longer, explicit run. It takes a phase token like the bare form: `netcheck check ..dns`.

### phase tokens (`dns`, `reach,dns`, `..pub`, `net..`, …)

Contrast (Selection): only the selected phases print, and the verdict is restricted to their chips. Implicit dependencies run silently.

### `pub`

Contrast (Selection): the methods are DNS-based, a single UDP query each with no TLS:
- `whoami.cloudflare` TXT CH (chaos class) @1.1.1.1
- `myip.opendns.com` A/AAAA @resolver1.opendns.com

`quick` uses only Cloudflare, per family. `all` uses every method (Google over v4 only) plus an HTTPS cross-check (`api.ipify.org`, and `api6.ipify.org` for v6, with no proxy).
- **Disagreement:** a disagreement between methods in the same family is a Warn, since it suggests a proxy or a split path. A family's rows are held until all of its methods finish (bounded by `-t`), so the disagreement can be marked.
- **No route:** a family with no route collapses to a single Skip row.
- **Wire code:** queries use netcheck's own minimal DNS wire code (CHAOS TXT, A/AAAA, PTR).

### `arp`: gateway identity

Contrast (Selection): the default (`quick`) run is local-only and instant. It reads the ARP/NDP tables and the on-disk OUI database, but skips the gateway name lookups (PTR and mDNS), each of which can wait the whole cap when nothing answers. The name lookups run under profile `all` (`check`) and with `-v`. In `quick`, the gateway row's hint is `netcheck arp -v`.

Contrast (Selection): the gateway's **self-advertised name** comes from the first source that answers within the cap:
- PTR via the LAN resolver
- mDNS reverse lookup (`dns-sd -q <rev>.in-addr.arpa PTR`)
- DHCP option 12/15 from the offer

The PTR lookup uses netcheck's own wire code: some routers answer without the RD/RA flags, and Go's resolver drops those answers. It asks the DHCP DNS server first, then the gateway. `dns-sd` runs at the same time and stops at its first PTR line.

The row shows the OUI (Organizationally Unique Identifier) prefix and its vendor (`e8:2c:6d SmartRG`), or `private` when the MAC is locally administered. The vendor comes from an on-disk database. No table is embedded, and nothing is fetched during a run. The first file found wins:
1. `$NETCHECK_OUI`
2. `~/.config/netcheck/oui.txt`
3. the cache `$XDG_CACHE_HOME/netcheck/manuf`
4. Homebrew (`/opt/homebrew`, `/usr/local`, `/home/linuxbrew/.linuxbrew`) `share/wireshark/manuf`, `share/arp-scan/ieee-oui.txt` and `share/nmap/nmap-mac-prefixes`
5. Linux `/usr/share/ieee-data/oui.txt`, `/usr/share/hwdata/oui.txt`, `/usr/share/misc/oui.txt`, `/usr/share/arp-scan/ieee-oui.txt` and `/usr/share/nmap/nmap-mac-prefixes`

With no database, the row's hint is `netcheck oui update`. The default view also shows a v6 gateway row when there is a v6 default route. Under `-v`, the neighbour list leaves out permanent, broadcast and multicast entries.

### `wifi`

Contrast (Selection): the sources are, in order:
- `ipconfig getsummary en0`
- `system_profiler SPAirPortDataType -json`
- `wdutil info`, only with `--sudo`, never prompting by default

SSID and BSSID may come back redacted unless the terminal has Location Services permission. The row then says `redacted (needs Location)`.

Contrast (Selection): `system_profiler` takes about 3.7s, so it runs only under profile `all` (and so `check`) or with `-v`, capped at 2×`-t`. `quick` reads only `getsummary` (instant: link and security) and hints at `system_profiler`. This keeps the default run near 0.1s. On macOS 15.8.3, `system_profiler` returns channel, PHY, signal and noise, rate, MCS and country without permission, but never a BSSID.

Contrast (Output): one compact row in the default view. `-v` gives one row per field. A signal at or below -75 dBm, or no association, is a Warn.

### `oui [path | update | clear]`

Contrast (Record): local cache management, never logged.
- **`path`** (the default) prints which database is in use, with its age and entry count.
- **`update [--force]`** fetches Wireshark's generated `manuf` from `https://www.wireshark.org/download/automated/data/manuf` into the cache. This is a single plain GET, the only fetch netcheck makes outside a check.
  - The new file replaces the cache atomically, and only if it parses to more than 10k entries (the real file is about 59k).
  - A cache younger than 7 days is kept, because the publisher asks for no more than weekly downloads. `--force` overrides this.
- **Exit codes:** `path` with no database is 1, and an `update` or `clear` failure is 2.
- **`clear`** removes the cache.

### `history [-n N] [--by-net]` · `history diff [A] [B]`

Contrast (Record): read-only, and never logged. `diff` defaults to the last two runs (A and B are run ids, or negative offsets such as `-1`). It shows a per-phase row diff that ignores ms jitter, plus a unified diff (stdlib Myers) of the raw outputs that changed. `-by-net` lists the most recent network first.

### `config`

| command | does |
|---|---|
| `config` | lists every setting: value, the layer that set it, and what it does |
| `config get KEY` | prints just the value |
| `config set KEY VALUE` · `config unset KEY` | changes one key in the file, and keeps the rest, including profiles and keys it doesn't know |
| `config path` | prints the file's path |

Contrast (Record): never logged.

### `place`: where am I, by network

Poor man's location. Apple matches the Wi-Fi access points in range against a world map; `place` matches the network you are on against the ones you have been on. Names are yours, matching is local, and **nothing is sent**: it reads the route, DHCP lease and neighbour tables.

**The simple form** prints one line, and is meant for scripts and prompts:

| you are on | `netcheck place` prints | exit |
|---|---|---|
| a named network | `home mac:e8:2c:6d:00:00:01` | 0 |
| an unknown router, but known devices | `~home mac:02:00:00:00:00:09` (`~` = inferred) | 0 |
| an unnamed network | `mac:e8:2c:6d:00:00:01` | 1 |
| no network | `none` | 2 |

The ID is always the last field and the strongest one available, so `netcheck place | awk '{print $NF}'` works in every case. `-v` adds the evidence, and `--json` dumps everything.

**ID ladder**, strongest first:
1. `mac:<gateway MAC>`.
2. `shared:<gateway MAC>,<LAN>[,<domain>]` for virtual-router MACs (VRRP, HSRP), which many sites share.
3. `lan:<LAN>,<gateway>[,<domain>]` when the gateway's MAC is unknown. It's weak: `192.168.1.0/24` is everywhere. A name found through it is printed with `~`.

When the default route is a tunnel (a VPN or exit node), the DHCP interface and its router are used, so a VPN doesn't hide where you are.

**Learning:** every logged run records its network under its ID (LAN range, gateway, DHCP server and domain, run count, first and last seen) and the devices seen on it. Networks known only by a `lan:` ID are not learned. Existing history is imported once. Naming a network later therefore covers every earlier visit.

**Inference:** an unknown gateway that shares two or more devices with a named network is inferred to be that place, e.g. after a router swap. Only globally unique MACs count, because private ones rotate. A tie between places infers nothing. The same LAN range, gateway and domain without shared devices is only mentioned under `-v`.

**Naming:**

| command | does |
|---|---|
| `place save NAME` | scans the local tables now, and names this network |
| `place save NAME --last` | names the last logged network, with no scan |
| `place save NAME --run REF` | the same for one run: an id, or a negative offset as in `history diff` |
| `netcheck --place=NAME` | runs the checks, and names the network they ran on |
| `place list` | every learned network, named or not, most recent first |
| `place rename OLD NEW` | renames a place |
| `place forget NAME` | the dual of `save`: removes the name and the saved location, and keeps the learned network |

A name is one word (letters, digits, `.`, `_`, `-`), compared case-insensitively. A place can have several networks.

**Tags** are for one-offs: `+NAME` notes where you are *this time*, without naming the network. Tethering is the main case, since a phone's network is wherever the phone is.

| command | does |
|---|---|
| `netcheck +cafe` (any check: `dns +cafe`) | runs the checks, and tags that run |
| `place +cafe` | tags this network now, with no checks (`--last` / `--run REF` tag a past run instead) |
| `place forget +cafe` | removes the tag everywhere, and the locations only it was given to. A named network keeps its own copy, and the output says so |

- **Advisory:** a tag is never checked for conflicts, never used for matching, and doesn't change exit codes. Several can be added.
- **Shown** between the name and the ID while it is fresh, which means 12 hours on the same network: `+cafe mac:…`, or `home +party mac:…`. The ID stays last. `history` shows each run's tags, and `place list` counts them per network.
- **Not escalation:** `+` in front of a word tags, `+` after a selection escalates (`dns+ +cafe` does both).

**Conflicts** are refused (exit 1), with the evidence and the flag that overrides:
- **The name is in use** for another network: `--add` makes this a second network of that place.
- **This network has another name**, or its devices belong to another place: `--force`.

Saving the same name again is a no-op. A LAN range, gateway or DHCP domain that differs from what was learned for the same MAC is reported but doesn't block, and neither does a phone hotspot (`172.20.10.0/28`), which travels with the phone.

Contrast (Output): checks show the place in the footer (`net … · place home`) and as `place` in the JSON summary. The verdict and exit code never depend on it.

Contrast (Record): names and learned networks live in `history.db`. `place` scans are not logged as runs.

**Not a trust signal:** a gateway MAC can be copied. Use a place to label and compare, never to relax security.

### `lan`: what else is on this network

Lists the devices on the network you're on: address, MAC, vendor, who reported them, and when. Contrast (Selection): takes no phases or probe filters.

**The default sends nothing.** It reads the kernel's neighbour tables and the copies that every logged run kept in history, so past visits are already covered.

| command | shows | sends |
|---|---|---|
| `lan` | devices in the tables now, or seen in the last 24 hours | nothing |
| `lan --since 7d` · `lan --all` | the same, further back · everything ever seen here | nothing |
| `lan --net REF` | another network, from history: a place name or an ID from `place list` | nothing |
| `lan --names` | adds names, by asking the LAN's DNS server for each address | 1 DNS query per address |
| `lan --sweep` | first nudges every address in the range, so quiet devices show up | 1 UDP datagram (port 9) per address, plus the ARP requests that causes |
| `lan dns` | each LAN DNS server: what it answers, and which names it knows | about 6 queries per server, plus 1 per known address |

- **Sources** name who reported a device: `arp`, `ndp` (the tables now), `log` (history), `ptr` (a DNS name). Roles (`gateway`, `dhcp`, `dns`) come from the DHCP lease and the route.
- **`now` means "in the table now"**, not "online": the kernel keeps entries for minutes after a device leaves. Addresses that were asked for and didn't answer are only counted, in the footer.
- **One device, several addresses:** rows are per MAC, with IPv4 first. A device with a private MAC says `private`, and may appear again under a new MAC when it rotates.
- **Which network:** history is matched by the same ID as `place`. A network with only a weak `lan:` ID has no history.
- **Exit codes:** 0 listed, 1 nothing to list or refused, 2 no network, 3 usage. `--json` prints one object per device.

**Limits on what's sent**, because probes have a footprint and home routers are fragile:
- Only private addresses inside the interface's own range are ever contacted. A public DNS server offered by DHCP is listed as skipped.
- Queries go one at a time, 20 ms apart. After 3 timeouts in a row the rest are skipped, and the output says so. The whole command stops after 10 s with what it has.
- `--sweep` covers at most 1024 addresses (a /22). It's refused on a network you haven't named, since that may be someone else's: `place save NAME` first, or `--force`.

Contrast (Record): not logged as a run. Names and sweep results aren't stored yet.

**`lan dns`** asks each server (DHCP-offered, resolv.conf, and the gateway) over UDP and TCP for `example.com`, then for its software version (`version.bind`, a CHAOS-class query many servers refuse), the SOA and NS of the DHCP domain, and the name of each known address. Servers are shown separately, so disagreements are visible. It never attempts a zone transfer.

Later: what the network offers, not only who's on it ([`roadmap.md`](roadmap.md)), and stored names. Port checks belong in a plugin.

### `where` (plugin `netcheck-where`)

Contrast: an optional plugin, because macOS has no stock CLI for CoreLocation. `helper/where/build.sh` builds a small app, signs it (see Signing) and installs it in `~/.config/netcheck/libexec/`.
- **Why an app:** macOS grants Location to a signed bundle. The helper holds the permission itself, so the terminal doesn't need it. The first `netcheck where` asks; `netcheck where --status` never does.
- **Output:** `LAT LON ±METRES`, or `--json` with `lat`, `lon`, `acc`, and the `ssid` and `bssid` that the same permission unlocks.
- **With `place`:** `place --where`, `place save NAME --where` and `place +NAME --where` take a fix. It can't be combined with `--last` or `--run`, because the fix is for here and now. If no fix arrives, the name or tag is still saved and the reason is printed.
- **Sign-off:** any program running as you can start the helper, so the helper asks for Touch ID (or your password). Like ssh-agent, one approval lasts 5 minutes (`OPEN_FOR=SECONDS` at build time, 0 for every time), and ends early on sleep or screen lock. The running helper remembers it, so there's no file to forge; while it's open, other programs can ask too. `netcheck where --status` shows the time left. The choice is compiled into the signed executable, so a caller can neither leave it out nor edit it. `CONFIRM=0 helper/where/build.sh` builds one that doesn't ask; then granting Location to it is like granting it to your terminal. To revoke: System Settings > Privacy & Security > Location Services, or delete the app.
- **Footprint:** unlike `place`, this asks Apple's location service.

**Policy:** the `where` setting decides when a check asks. Without the helper installed, nothing ever asks.

| `where` | asks |
|---|---|
| `auto` (default) | once on each new network; on a hotspot, when the Mac has probably moved |
| `new` | once on each new network, never on a hotspot |
| `always` | on every whole run |
| `never` | never |

- **Once:** `-w` / `--where` asks now, whatever the policy; `--no-where` skips it; `--where=new` changes the policy for one run.
- **It never holds up results.** It asks after the verdict is printed, and Ctrl-C skips it. The exit code doesn't depend on it.
- **It only asks a person, when an answer is possible:** whole runs, at a terminal, with working internet. Scripts, cron, `--json`, single phases and broken networks never prompt.
- **After a refusal** it leaves that network alone for 24 hours.
- **"Probably moved"** on a hotspot: the Mac slept since the last fix, or 12 hours passed, and at least 30 minutes passed. Each re-test that finds the Mac in the same spot doubles that wait, up to a day; a move resets it. `-vv` prints the reason either way.

**Hotspots** travel, so a fix taken on one is noted for that moment and its `+tags`, never saved with the network. A network counts as travelling when, in this order:
1. you said so: `place save NAME --moves`, or `--stays` for the opposite;
2. its fixes are more than 2 km apart;
3. it uses the iPhone hotspot range, `172.20.10.0/28`;
4. macOS marks the interface `EXPENSIVE` (`ifconfig -v`), which is its own hotspot and metered detection.

A hotspot's vendor prefix is no help, because phones use private MACs.

**Near:** a fix within 250 m of a named place's location, or of an earlier fix that had a `+tag`, says so: `near +ikea`.

## Signing (macOS): `tools/localsign/localsign.sh`

Gives each app its own lasting identity on this Mac, with no Apple account. macOS ties a permission to the app's signature: an ad-hoc signature changes with every build, so every rebuild asks again, while a certificate's doesn't.

| command | does |
|---|---|
| `localsign.sh new APP` | creates a self-signed code-signing certificate for APP |
| `localsign.sh sign APP PATH [codesign flags]` | signs with it |
| `localsign.sh list` · `unlock` · `lock` | shows the identities · opens the keychain from a terminal, e.g. over SSH · locks it now |

- **Sign-off, like ssh-agent:** the keys live in their own keychain with its own password. It unlocks when you sign and locks itself after 5 minutes (`LOCALSIGN_TTL` seconds) or on sleep. While it is open, anything running as you can sign with it, as with ssh-agent. Keys can't be exported from it.
- **No CA:** one self-signed certificate per app needs no trust change. A local CA would need to be trusted for code signing on this Mac before `codesign` accepts its certificates (measured on macOS 15.8), and would add a key that can mint identities for any app. It would only pay off for a rule that covers "all my apps" at once.
- **What it doesn't do:** it doesn't satisfy Gatekeeper on other Macs, and it can't pre-approve permission prompts. macOS still asks once per app.
- `helper/where/build.sh` uses the `netcheck-where` identity when it exists, else `$SIGN_ID`, else an ad-hoc signature.

## Single-file distribution (gorun)

`go run ./tools/gorun` writes `dist/netcheck.go`: one executable Go file holding the readable source of the whole tool.
- **Running it:** `./netcheck.go dns:cf`. It uses [gorun](https://github.com/erning/gorun) if installed, else the `go` command. The first run compiles, later runs start from `~/.cache/netcheck/`. Exit codes are netcheck's own, unlike `go run`.
- **Dependencies:** a Go toolchain only. The `modernc` backend is left out, so nothing is downloaded.
- **Tests:** `./netcheck.go --self-test [go test flags]` runs the bundled test suite. It is recognised only as the first argument, and `help` doesn't list it.

## Status

| feature | status |
|---|---|
| phases reach/net/dns, arrival order, JSONL, opt-in JSONL log | done (v0.5) |
| phase order `reach,dns,pub,net,wifi,arp`, reorder buffer | done (0.5.3) |
| phase tokens (list, `..x`, `x..`, `x..y`), implicit deps | done (0.5.1) |
| `quick` default / `check` = `all` / named profiles | done (0.5.2) |
| config layers with on/off at each (`config.json`, env, flag) | done (0.5.1) |
| `-v` / `-vv` / `-vvv` | done (0.5.3) |
| hints, `--explain`, `--focus` highlight | done (0.5.3) |
| `pub`, `wifi`, `arp` (gateway identity, full table) | done (0.5.5) |
| SQLite history, raw capture, `history diff`, JSONL import | done (0.5.4) |
| interface filter `-i` | done (0.5.2) |
| `place`: learned networks, names, conflicts, inference | done (0.5.15) |
| `netcheck-where` helper app, `place --where` | done (0.5.16) |
| `+NAME` tags | done (0.5.18) |
| `localsign.sh`, Touch ID sign-off in the helper | done (0.5.19) |
| `config`, every setting in every layer | done (0.5.21) |
| `where` policy, hotspot detection, 5-minute sign-off | done (0.5.22) |
| gorun single-file bundle, `--self-test` | done (0.5.17) |
| `lan`: devices now and from history, `--names`, `--sweep`, `lan dns` | done (0.5.26) |
| IP range tinting | concept |

## Parked: the resolver (separate binary)

Nameserver swapping belongs here, not in netcheck. The resolver is a local DNS server along the lines of Tailscale's MagicDNS or acme-dns, and it reuses netcheck's probes:
- local rules and filters for inclusion
- its own status history and logging
- optional query logging with levels of anonymization
- log rotation, later

The model: rules (forward, block, allow by client) grouped into profiles, and profile sets chosen by network (`place`), with a query log.

## Examples

The selection examples live in one table (`internal/app/examples.go`). A golden test parses every example and checks its canonical form and expansion (`internal/app/testdata/examples.golden`, refreshed with `go test ./internal/app -run Examples -update`). The same table prints in `netcheck help select`, with the forms that need no quoting first.

## Open questions

1. **shell-safe alternation:** the user asked for `( … )` groups, but parentheses need quoting in bash and zsh. A shell-safe alternative is `,` for alternatives within a dimension, `:` to narrow, and separate arguments as separate parts: `netcheck reach:v4 dns:cf,quad9:A,AAAA`. Here record types are one more facet dimension, and shell brace expansion (`dns:{cf,quad9}`) works for free. The cost is that today's `reach,dns` phase list becomes the same "alternatives" rule, applied to the phase dimension. Keep `( )`, switch, or accept both with one canonical form?

2. **other:** add or modify anything.

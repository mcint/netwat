# netcheck

Never-wait network triage for macOS (primary) and Linux/WSL2. Go, with a stdlib-only default build.

Every probe runs at once under a per-probe cap (`-t`, default 2s). Rows print in phase order: `reach, dns, pub, net, wifi, arp`. A verdict then names the likely layer and the next step, and each row carries a grey `# command` to dig deeper. The default run takes about 0.1s. Contract: [`docs/specs/cli.md`](docs/specs/cli.md).

## Build

```sh
go test ./... && go build -o ~/bin/netcheck ./cmd/netcheck
go build -tags modernc -o ~/bin/netcheck ./cmd/netcheck                      # in-process SQLite instead of the sqlite3 CLI
go build -ldflags "-X main.devN=$(git rev-list --count HEAD)" ./cmd/netcheck  # version 0.5.5.devN+rev
```

One file to hand someone who has Go (nothing to download, readable source, tests included):

```sh
go run ./tools/gorun         # writes dist/netcheck.go
./dist/netcheck.go dns:cf    # compiles once, then starts from ~/.cache/netcheck
./dist/netcheck.go --self-test
```

## Use

```sh
netcheck                    # quick profile, every phase
netcheck check              # long run (profile all: more targets, every pub method, full wifi via system_profiler)
netcheck dns github.com     # one phase; names are positional
netcheck reach,dns  ..pub  net..  dns..net   # a list, up to, from, a range (dependent phases run silently)
netcheck github.com         # bare name: default check resolving it
netcheck :quad9  dns:cf  reach:4  reach:9.9.9.10  dns:github.com   # probe filters (see spec)
netcheck dns:192.0.2.1+     # + escalates: on failure, also run the phases before it
netcheck oui update         # cache Wireshark's OUI list (weekly at most) for gateway vendor names
netcheck -S                 # print rows as probes return instead of in phase order
netcheck --focus=dns -v     # highlight a phase; -v more rows, -vv stages + setting sources, -vvv raw output
netcheck --explain          # each row's deeper command on its own line
netcheck -json | jq .
netcheck history [-n N] [-by-net]
netcheck place              # which known network is this? "home mac:…", or just the ID if unnamed
netcheck place save home    # name it (--last: the last logged network, no scan); place list shows all learned
netcheck history diff       # what changed between the last two runs, rows and raw command output
```

**Settings** resolve as built-in < `~/.config/netcheck/config.json` < `NETCHECK_<KEY>` < flag, and every layer can switch a setting either way (`"log": false`, `NETCHECK_LOG=1`, `--no-log`). `netcheck config` lists them all, and `netcheck config set KEY VALUE` changes one. Logging is on by default and goes to `~/.local/state/netcheck/history.db` (`$NETCHECK_DB` overrides it). Named profiles go in `config.json` under `profiles` (schema in the spec). Exit codes: 0 ok, 1 warn, 2 broken, 3 usage.

## Location (macOS, optional)

`helper/where/build.sh` builds and installs `netcheck where`, a small signed app that holds the Location permission so your terminal doesn't need it. Then `netcheck place save home --where` stores a fix with the network. The helper asks for Touch ID, good for 5 minutes, because any program running as you can start it. Once it's installed, checks ask once on each new network, and on a hotspot when you've probably moved. Change that with `netcheck config set where new|always|never`, or ask now with `netcheck -w`. Run `tools/localsign/localsign.sh new netcheck-where` once first, so macOS keeps the permission across rebuilds. Without it, `place` works from the network alone.

## Extending

`netcheck foo` runs `netcheck-foo`. It looks first in `~/.config/netcheck/libexec/`, ignoring files that are group- or world-writable, then on `PATH`. The plugin gets `NETCHECK_VERSION`, `NETCHECK_DB` and `NETCHECK_LOG_FILE` in its environment.

## Layout

| file | role |
|---|---|
| `main.go` | CLI, runner (per-phase accounting), verdict, plugin dispatch |
| `phase.go` / `config.go` / `profile.go` | phase tokens and deps, layered settings, profiles |
| `print.go` / `order.go` | printer, hints, terminal escaping / phase-order reorder buffer |
| `probes.go` / `hint.go` | reach, dns, net probes / deeper-command hints |
| `pub.go` / `dnswire.go` | public IP via DNS / minimal DNS wire codec |
| `wifi.go` / `arp.go` / `oui.go` | the wifi, arp and gateway-identity phases |
| `place.go` | learned networks, place names, conflicts |
| `history.go` / `store*.go` / `linediff.go` | SQLite history (sqlite3 CLI or modernc), `history diff` |
| `parse*.go`, `testdata/` | platform parsers, scrubbed real fixtures |

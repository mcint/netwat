# netcheck

**Find out which layer of your network is broken, usually in well under a second.**

netcheck runs every check at once, each under a hard time cap, and prints a verdict: the layer most likely at fault and what to try next. It's a single Go binary with no third-party dependencies by default. macOS comes first; Linux and WSL2 (Windows Subsystem for Linux) are supported.

```console
$ netcheck
✓ REACH tcp4 quad9                 18.3ms  9.9.9.9:443
✓ REACH icmp4 gateway               3.7ms  192.168.42.1
✓ REACH captive apple              26.4ms  none (apple answered as expected)
✓ DNS   system                     12.0ms  example.com → 104.20.23.154 +3
✗ DNS   lan 192.168.42.1                   example.com  timeout
✓ DNS   quad9 9.9.9.9              16.7ms  example.com → 172.66.147.243 +3
· NET   default v4                         via 192.168.42.1 dev en0
· ARP   gateway                            192.168.42.1 · e8:2c:6d SmartRG
```

*(Shortened, with example addresses. The full run also covers public IP, Wi-Fi and IPv6, and ends with the verdict.)*

## Install

```sh
go install github.com/mcint/netcheck/cmd/netcheck@latest
```

Or from a checkout: `go build -o ~/bin/netcheck ./cmd/netcheck`. If another `netcheck` is already on your `PATH`, use a different file name, such as `-o ~/bin/mcnetcheck`. Run history uses the `sqlite3` command that ships with macOS; add `-tags modernc` to build SQLite in instead.

## What you can ask

| question | command |
|---|---|
| What's broken? | `netcheck` |
| Look harder: more targets, full Wi-Fi details | `netcheck check` |
| Just DNS, for this name | `netcheck dns github.com` |
| Is it Quad9, or only over IPv6? | `netcheck :quad9` · `netcheck reach:v6` |
| What command would show me more? | `netcheck --explain` |
| What changed since the last run? | `netcheck history diff` |
| Which network am I on? | `netcheck place` · `netcheck place save home` |
| What else is on this network? | `netcheck lan` |
| What does the router's DNS know? | `netcheck lan dns` |
| Where was I when I ran this? (macOS, optional) | `netcheck where` |

Phases run and print in the order `reach, dns, pub, net, wifi, arp`. You can pick one (`dns`), a list (`reach,dns`) or a range (`..pub`), and narrow with `:`. `netcheck help select` has worked examples. Exit codes: 0 ok, 1 warnings, 2 broken, 3 usage.

### Devices on the network

```console
$ netcheck lan
lan 192.168.42.0/24 · home · mac:e8:2c:6d:00:00:01 · 3 shown, 2 in the table now
ip               mac                vendor               name                     sources      first      last       runs
192.168.42.1     e8:2c:6d:00:00:01  SmartRG              (gateway,dhcp,dns)       arp,log,ndp  16d        now          51
192.168.42.5     00:17:88:00:00:01  PhilipsL             -                        arp,log      16d        now          49
192.168.42.23    02:00:00:00:00:07  private              -                        log          3h         3h            2
```

This sends nothing: it reads the kernel's neighbour tables and the copies kept by past runs. `--all` goes back to the first run, `--names` asks the LAN's DNS server for names, and `--sweep` nudges quiet devices. Vendor names need an OUI (Organizationally Unique Identifier) list on disk; `netcheck oui update` fetches one.

## Principles

- **Never wait.** No probe blocks another, and nothing runs past its cap.
- **Narrow first.** Look at the most specific layer before widening.
- **Disagreement is the diagnosis.** If the system resolver and a direct query differ, the fault is in the OS's DNS settings, not the server.
- **Probes have a footprint.** The defaults go easy on home routers, and anything that scans has to be asked for.
- **Output teaches.** Every row can show the ordinary command that digs deeper.

## What it stores and sends

- **Stored on your machine only:** each run, including raw command output, in `~/.local/state/netcheck/history.db`. That contains MAC addresses and network names. `--no-log` skips one run; `netcheck config set log false` turns it off.
- **Sent in a default run:** test queries for `example.com` to public and local DNS servers, TCP and ping to Quad9, a captive-portal check, and a public-IP lookup over DNS. `netcheck check` contacts more providers.

Settings resolve as built-in < `~/.config/netcheck/config.json` < `NETCHECK_<KEY>` < flag; `netcheck config` shows each value and where it came from.

## Extending

`netcheck foo` runs `netcheck-foo` from `~/.config/netcheck/libexec/` or `PATH`, as git does. The macOS location helper is one of these: [`helper/where`](helper/where) builds a small signed app that holds the Location permission, so your terminal doesn't need it.

To hand netcheck to someone who has Go, `go run ./tools/gorun` packs the whole source into one executable file, `dist/netcheck.go`.

## Layout

| path | what |
|---|---|
| `cmd/netcheck` | the binary: a few lines that call `internal/app` |
| `internal/app` | CLI, phases, probes, printer, verdict, history, subcommands |
| `internal/dnswire` | minimal DNS wire format and client |
| `internal/oui` | MAC address to vendor |
| `internal/store` | SQLite through the `sqlite3` command or modernc |
| `internal/linediff` | line diffs |
| `internal/termsafe` | makes network text safe to print |
| `helper/where` | macOS location helper (Swift) |
| `tools/` | single-file bundler, local code signing |
| `site/` | the project page |

The CLI contract is [`docs/specs/cli.md`](docs/specs/cli.md). [`docs/`](docs/README.md) lists the rest, including [how this grew from a shell script](docs/meta/growth.md) and [notes on using jj](docs/meta/jj.md).

## Develop

```sh
go vet ./... && go test ./...
```

Change the spec, then the tests, then the code. Commits follow Conventional Commits with a scope, each one passing on its own.

## License

[MIT](LICENSE)

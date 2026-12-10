# netcheck

Never-wait network triage for macOS (primary) and Linux/WSL2. Stdlib-only Go, no dependencies.

Every probe runs at once with a per-probe cap (`-t`, default 2s). Rows stream as they finish, then a verdict names the most likely layer and the next step. Ctrl-C prints a verdict from whatever has finished.

## Build

```sh
go build -o ~/bin/netcheck .        # or: go install .
go test ./...                       # parser tests (macOS scutil/ipconfig samples)
```

## What it checks

1. **reach**: TCP:443 and ICMP to Quad9, Cloudflare and Google over v4 and v6, a gateway ping, and Apple's captive-portal probe (bypasses any HTTP proxy).
2. **dns**: the OS resolver path (getaddrinfo / libSystem on macOS) against direct queries to public servers, each DHCP-offered server, Tailscale's 100.100.100.100 when a tailnet address is present, and any loopback stub in resolv.conf. A `.invalid` canary catches NXDOMAIN hijacking.
3. **net (info)**: interfaces with CIDR, default routes, gateway MAC, the DHCP offer, and the resolver config.
   - **macOS**: `route get`, `arp`, `ipconfig getpacket`, `scutil --dns`, `/etc/resolver/*`.
   - **Linux**: `ip route`/`ip neigh` (falls back to `/proc/net/route`), networkd leases, `nmcli`, dhclient leases, `resolvectl`, the resolv.conf symlink, and WSL detection.

## Usage

```sh
netcheck                      # everything
netcheck dns github.com -tcp  # names are positional; flags go anywhere
netcheck info -v              # scoped/mdns resolvers, all DHCP options
netcheck -json | jq .         # JSON lines, then a {"type":"summary"} record
NETCHECK_LOG=1 netcheck       # append the run to ~/.local/state/netcheck/runs.jsonl
netcheck history -by-net      # per-network (gateway MAC) breakage rate and median DNS ms
```

Exit codes: 0 ok, 1 warnings, 2 broken, 3 usage.

## Extending

`netcheck foo` runs `netcheck-foo`. It looks first in `~/.config/netcheck/libexec/`, where group- or world-writable files are ignored, and then on `PATH`. The plugin gets `NETCHECK_VERSION` and `NETCHECK_LOG_FILE` in its environment. Candidates: `mtr`, `speed` (macOS `networkQuality`), `mdns`, `dns-grid`.

## Layout

| file | role |
|---|---|
| `main.go` | CLI, streaming printer, verdict rules, log, plugin dispatch |
| `probes.go` | reach and DNS probes, NetInfo, history |
| `parse.go` | macOS output parsers, platform-neutral so they're testable anywhere |
| `net_darwin.go` / `net_linux.go` / `net_other.go` | per-platform gathering and ping argv |

## Toward the resolver daemon

The history log records the gateway MAC as `netid`, so it already builds up per-network quality data. That data can later drive profile selection (home / cafe / Noisebridge / tailnet) in a resolver daemon.

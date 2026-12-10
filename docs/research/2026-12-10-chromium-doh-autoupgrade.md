---
question: "Does Chromium/Brave 'automatic' Secure DNS upgrade an OS resolver of 9.9.9.11 (Quad9 with ECS) to DoH when Tailscale's 100.100.100.100 is listed first?"
date: 2026-12-10
kind: full-report
tldr: "Probably yes, but not confirmed for Brave. In Chromium source, 9.9.9.11 is in the provider list (entry Quad9Cdn, DoH https://dns11.quad9.net/dns-query, feature enabled by default, hidden from the settings dropdown). The upgrade matches each system nameserver separately, so a non-matching 100.100.100.100 doesn't block it. Quad9's 9.9.9.9 entry is disabled by default, which makes .11 the better choice for auto-upgrade. What Brave does, and whether callers add gates (VPN, policy), is unverified."
---

# Chromium Secure DNS automatic upgrade and Quad9 9.9.9.11

## Findings (Chromium `main`, read 2026-12-10)

- **Provider list** ([doh_provider_entry.cc](https://chromium.googlesource.com/chromium/src/+/main/net/dns/public/doh_provider_entry.cc)):
  - `Quad9Cdn`: IPs 9.9.9.11, 149.112.112.11, 2620:fe::11, 2620:fe::fe:11. DoH `https://dns11.quad9.net/dns-query`, DoT `dns11.quad9.net`. `display_globally=false` (so it's not in the dropdown), feature `kDohProviderQuad9Cdn` **enabled by default**.
  - `Quad9Secure`: 9.9.9.9, 149.112.112.112. DoH `https://dns.quad9.net/dns-query`. Shown in the dropdown, but feature `kDohProviderQuad9Secure` **disabled by default**.
  - `Quad9Insecure`: 9.9.9.10.
- **Upgrade rule** ([dns_util.cc](https://chromium.googlesource.com/chromium/src/+/main/net/dns/dns_util.cc)): `GetDohProviderEntriesFromNameservers` checks each system nameserver against each provider and adds any enabled entry whose IPs contain it. That makes it **any-match**: non-matching servers are skipped, and they don't block the upgrade.
- **DoT:** there is a separate path, `GetDohUpgradeServersFromDotHostname`, which matches on a DoT *hostname* (e.g. Android Private DNS). IP nameservers are not upgraded to DoT.
- **Not in this file:** gating by Secure DNS mode, enterprise policy or VPN detection. Callers may apply any of these; unverified.

## Implication for this Mac

The system default resolvers are `100.100.100.100, fd7a:115c:a1e0::53` (Tailscale) and `9.9.9.11`. In automatic mode, upstream Chromium would add `dns11.quad9.net` DoH. **Unverified:** whether Brave ships the same list and flag defaults, whether Brave has its own gate, and whether Chromium sees 9.9.9.11 at all, given that macOS presents scoped resolvers through `scutil`.

## How to check, in the browser

- `brave://net-internals/#dns` (or `chrome://`): shows the effective Secure DNS mode and the DoH servers in use.
- `https://on.quad9.net`: says whether your queries reach Quad9 (not over which transport).
- `https://1.1.1.1/help`: the same for Cloudflare, including the transport.

netcheck can't observe the browser's resolver. The planned browser-path check (handoff §5.3) could still read Brave's `Local State` `dns_over_https` mode and templates, and say what the browser is *configured* to do.

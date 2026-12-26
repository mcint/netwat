---
title: "Roadmap: LAN services, then sites"
date: 2026-12-26
kind: spec
status: draft; nothing here is built unless marked
tldr: >
  Two directions that look alike but aren't. "What does this network offer?"
  (DHCP, DNS, mDNS) extends `netcheck lan`. "What's wrong with this site?"
  (HTTPS records, HSTS, certificates) is a different question, so it becomes
  a separate component, netcheck-site.
---

# Roadmap: LAN services, then sites

## `lan`: what this network offers

`lan` lists who is here. The next step is what they offer. The rules in [`cli.md`](cli.md) hold: the default sends nothing, and anything that sends is asked for and bounded.

| command | question | source | sends |
|---|---|---|---|
| `lan dns` | what does each LAN DNS server know? | direct queries | built |
| `lan dhcp` | what did DHCP tell this machine, and did it change? | the saved lease (`ipconfig getpacket`), and past runs | nothing |
| `lan mdns` | which services are announced? | one browse for `_services._dns-sd._udp.local`, then one query per type | multicast, a few packets |
| `lan --services` | the device list, with what each one offers | the above, joined by address | the same |

- **`lan dhcp` first.** It's passive, history already holds every lease, and it's where rogue or changed DNS settings show up. Worth reading: DNS servers, search domains, router, captive portal URL (option 114), proxy discovery (option 252), and static routes (option 121).
- **Finding a second DHCP server** takes a broadcast request, and usually root. That's a component, not a flag.
- **mDNS and Avahi:** on macOS, use `dns-sd`, already a dependency; on Linux, `avahi-browse` when present. A stdlib fallback can send the query itself, since the DNS wire code exists. Service names often contain people's names, so they're stored like everything else but left out of any shareable report.
- **Sources stay visible:** a name from mDNS, one from DNS and one from DHCP can disagree, and that's worth showing.

## `netcheck-site`: what's wrong with this site

netcheck answers "is it my network?". Once that's a no, the question becomes "is it this site?", with different inputs (a URL), different timing and its own dependencies. By the test in [`growth.md`](../meta/growth.md) that's a component: `netcheck site example.com` runs `netcheck-site`.

| check | what it catches |
|---|---|
| HTTPS records in DNS (`HTTPS`/`SVCB`) | a browser choosing another endpoint, port or protocol than curl does |
| A and AAAA answers, each tried | one broken address behind a working name |
| certificate chain, names, expiry | the usual |
| CAA records against the issuer | a renewal that's about to fail |
| HSTS header (`Strict-Transport-Security`) | why `http://` never leaves the browser |
| HSTS preload list | the same, before the first visit; a whole top-level domain can be listed |
| redirect chain, each hop | loops, and downgrades to `http` |

- **Already possible:** `netcheck "dns(HTTPS):example.com"` shows the HTTPS record.
- **HSTS needs both checks.** The header is what the site says now; the preload list is what browsers ship. They can disagree, and removal from the list takes months to reach people.
- **Preload lookup:** from a cached copy of the list, like the OUI file, not a per-domain web query that tells someone which site you're debugging.

## Order

1. `lan dhcp`
2. `lan mdns`, then `--services`
3. `netcheck-site`, starting with HTTPS records and HSTS

---
title: Diagnosis model: layers, symptoms, blast radius
date: 2026-12-26
kind: ref
tldr: The model behind netcheck's phases and verdicts. Layers 0 to 9 from "it just works" to public resolvers, the ten symptoms people arrive with, and the B0 to B6 tags that say how far a fix reaches.
---

# Diagnosis model

## Layers

0 is what you experience. Higher numbers are further from you.

| layer | what |
|---|---|
| 0 | normal use: the browser or terminal just working |
| 1 | the app's own resolver choice: Secure DNS, proxy, PAC (proxy auto-config) |
| 2 | resolver API, `/etc/hosts`, mDNS (multicast DNS) |
| 3 | OS DNS config and cache: scoped resolvers, search domains |
| 4 | a local stub resolver, such as dnsmasq |
| 5 | upstream policy |
| 6 | transport: DHCP, route, link, VPN, captive portal |
| 7 | LAN servers |
| 8 | tailnet |
| 9 | public resolvers |

Session gates cut across all of them: portal logins, user timeouts, expired VPN keys.

Resolvers at different layers can disagree, and the disagreement is the diagnosis. If the system lookup and a direct query differ, look at layer 3. If the system and one app differ, look at layer 1.

## Symptoms

| id | what people notice |
|---|---|
| S1 | browser fails, terminal works |
| S2 | terminal fails, browser works |
| S3 | slow or hanging lookups |
| S4 | local names fail |
| S5 | `*.ts.net` names fail |
| S6 | public names fail, raw IP works |
| S7 | raw IP fails |
| S8 | wrong answer, hijack or captive portal |
| S9 | breaks after wake or a network change |
| S10 | broken for me, fine for others |

## Blast radius

Diagnose at the narrowest layer first, and prefer the fix that reaches least. Any fix netcheck offers is a dry run by default and says how far it reaches:

| tag | reaches |
|---|---|
| B0 | one invocation: a flag or environment variable |
| B1 | one app or profile |
| B2 | the user session |
| B3 | the host |
| B4 | one interface or network on the host |
| B5 | the LAN or tailnet |
| B6 | external |

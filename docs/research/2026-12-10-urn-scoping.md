---
question: "How do left-to-right hierarchical identifiers and selectors (URN-style scoping) handle separators, alternation, escaping, case and canonical forms, and what does that suggest for netcheck's selection grammar?"
date: 2026-12-10
kind: full-report
tldr: "Left-to-right scoping works where each step really sits inside the authority to its left (identity, provenance, delegated naming: URIs, ARNs, Go paths, reverse-DNS). It works badly where parts are independent facets forced into an order. Mature grammars split the two: an ordered head says *what*, and an unordered set behind a different sigil filters *which* (purl ?qualifiers, PromQL {labels}, k8s selectors). For netcheck, that means `:` should mark only the phase→facets edge, facets should be an order-free set with one canonical print order, and the grammar must avoid shell metacharacters: unquoted `(` `[` `{` break in bash/zsh."
---

# Left-to-right hierarchical scoping in identifiers and selectors

This was produced by a research subagent for the v0.6.2 grammar revision. The citations are the agent's own. For the user's framing ("URN style, where left things give scope to right things"), see the `cli.md` § Probe filters background note.

## 0. The one idea

DNS reads right to left; URNs, URIs, ARNs, Go import paths and most selector languages read left to right. In the left-to-right forms, the leftmost token picks the namespace, and everything after it is interpreted inside that namespace. In the good versions, the hierarchy follows **naming authority**: whoever owns a left prefix decides what can appear to its right. Trouble starts when the same left-to-right chain is used for things that don't nest.

## 1. The URI/URN family

- **RFC 3986** ([§3](https://www.rfc-editor.org/rfc/rfc3986#section-3)): `scheme ":" hier-part ["?" query] ["#" fragment]`. Each separator marks a different *kind* of edge:
  - `:` switches namespace.
  - `//` introduces the authority.
  - `/` goes down the hierarchy.
  - `?` carries non-hierarchical parameters.
  - `#` is a client-side sub-reference.

  Precedence is fixed by first occurrence, so the path may contain `:` and `@` freely (§3.3). `host:port` collides with IPv6, which is why IP literals are bracketed (§3.2.2). Escaping is percent-encoding (§2.1). Scheme and host are case-insensitive (§6.2.2.1). *Verdict: right.* The bracket hack is the scar.
- **RFC 8141 URNs** ([§2](https://www.rfc-editor.org/rfc/rfc8141#section-2)): `urn:NID:NSS` with r-, q- and f-components (`?+`, `?=`, `#`). §3.1 says those components are ignored for URN equivalence, so the grammar marks *identity* separately from *parameters of use*. *Right*, though the two-character sigils are forgettable.
- **tag: URIs** ([RFC 4151](https://www.rfc-editor.org/rfc/rfc4151)): `tag:example.com,2004:thing` pairs an authority with a date, so names stay valid after a domain changes hands. It's the cleanest fix for the problem reverse-DNS naming has (section 2).
- **Package URL** ([ECMA-427](https://ecma-tc54.github.io/ECMA-427/), [repo](https://github.com/package-url/purl-spec)): `pkg:type/namespace/name@version?qualifiers#subpath`.
  - `/` is the ordered hierarchy.
  - `@` is one distinguished attribute.
  - `?k=v` holds **unordered facets**: keys are lowercase, and builders sort them for a canonical form.
  - `#` points inside the artifact.
  - `type` is case-insensitive.

  *The best template for netcheck.* The pain point is that `namespace` means something different for each type.
- **OCI image refs** ([grammar](https://github.com/distribution/reference/blob/main/reference.go)): `[registry[:port]/]repo[:tag][@digest]`. `:` means *port* in the first component and *tag* in the last, and the parser has to guess whether the first segment is a registry, silently prepending `docker.io/library/` otherwise. *Hurt.* `@digest` (immutable) versus `:tag` (mutable) was the right call.
- **Maven** ([coordinates](https://maven.apache.org/pom.html#Maven_Coordinates)): `group:artifact:version[:packaging:classifier]`. The meaning depends on how many colons there are. *Mixed.*
- **AWS ARNs** ([docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html)): `arn:partition:service:region:account:resource`. The prefix has fixed arity, empty fields keep positions stable, and the last field swallows the rest. *Right* for identity and IAM wildcards; the empty fields are hard to read.
- **Kubernetes**: identity is `namespace/kind/name`. **Selection is separate**: [label selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/) are an unordered set (`env=prod,tier!=fe`, `env in (prod,qa)`). *Right*: hierarchy for identity, a facet set for selection, and each gets its own grammar. `in (…)` needs quoting in the shell.
- **Nix**: attribute paths `a.b.c` use quoting as the escape. [Flake refs](https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-flake.html) like `github:owner/repo?dir=x#packages.x86_64-linux.hello` show three edge kinds with three sigils, and `#` switches grammars.
- **Homebrew** ([taps](https://docs.brew.sh/Taps)): `user/repo/formula`, with a short-name default. That's benign because the fully qualified form is always accepted and printed.
- **Go import paths** ([module paths](https://go.dev/ref/mod#module-path)): domain first, *not* reversed, read left to right. Case is encoded as `!`+lowercase for case-insensitive filesystems.

## 2. Reverse-DNS naming

Java packages ([JLS §6.1](https://docs.oracle.com/javase/specs/jls/se21/html/jls-6.html#jls-6.1)), Android application ids, Apple bundle ids and D-Bus names ([spec](https://dbus.freedesktop.org/doc/dbus-specification.html#message-protocol-names-bus)) flip DNS so that the broadest scope comes first.

- **Gains:** delegation for free, sort and prefix locality, and a left-to-right reading.
- **Costs:**
  - ownership drift (`com.oldcompany.*` lives forever);
  - charset mismatch (`-` becomes `_`, lossily);
  - fake authority (`io.github.user`);
  - noise for local things.

*Right* for globally published identities; overkill for one tool's selectors.

## 3. Selector languages

- **CSS** ([Selectors 4](https://www.w3.org/TR/selectors-4/#specificity-rules)): the parts of a compound selector are *unordered facets*, while combinators are *ordered scope*, and specificity resolves conflicts. Order doesn't matter within a compound but does between compounds.
- **XPath** ([3.1](https://www.w3.org/TR/xpath-31/)): steps use `/`, and predicates in `[…]` filter the current step.
- **jq** ([manual](https://jqlang.org/manual/)): `.a.b`, with quoted keys. `..` is **recursive descent**, which is relevant to netcheck's `..pub`.
- **git** ([gitrevisions](https://git-scm.com/docs/gitrevisions)): postfix `~`/`^`, `@{…}` modifiers, `<rev>:<path>` where the path swallows the rest, and `A..B` ranges. **jj revsets** ([docs](https://jj-vcs.github.io/jj/latest/revsets/)) graduated to a real expression language (`::`, `..`, `| & ~`, functions).
- **systemd** ([unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html)): in `template@instance.type`, the parameter gets its own sigil (`@`), and `systemd-escape` handles escaping.
- **PromQL** ([basics](https://prometheus.io/docs/prometheus/latest/querying/basics/)): `metric{job="api",code=~"5.."}` is an ordered head followed by an **unordered matcher set**. It's the cleanest resolution of hierarchy versus facets.
- **pcap-filter** ([man](https://www.tcpdump.org/manpages/pcap-filter.7.html)): qualifiers combined with `and/or/not`. Parentheses need shell escaping, so everyone quotes the whole expression.
- **ssh/scp** ([scp(1)](https://man.openbsd.org/scp)): `user@host:path`, with a positional guess about the colon and `[::1]:path` for IPv6.

## 4. Design lessons

- **Separators as edge kinds:**
  - `:` switches namespace;
  - `/` is containment;
  - `.` is member access;
  - `@` marks a distinguished attribute or instance;
  - `#` is a consumer-side sub-reference;
  - `?`, `{}` and `[]` hold unordered parameters.

  Reusing one sigil for two kinds (Docker's `:`, Maven's positional `:`) forces the reader to know the schema.
- **Ambiguity traps:** values that contain the separator (IPv6, paths, dotted keys) need brackets, quoting, or a terminal component that swallows the rest. Watch also for positional guessing, and for implicit default authorities that are never printed back.
- **Alternation and grouping in a shell:**
  - `{a,b}` is brace-expanded by the shell into separate words.
  - Unquoted `(a,b)` is a syntax error in bash and a glob qualifier in zsh.
  - `[a,b]` is a glob, and zsh's `NOMATCH` turns it into an error.
  - k8s `in (…)` needs quotes.

  CLIs either accept quoting (tcpdump, kubectl) or use a shell-inert separator inside a value.
- **Escaping:** percent-encoding, quoting, or an escaper tool. What matters is that print(parse(x)) round-trips.
- **Case:** structural parts are case-insensitive with a lowercase canonical form; payload keeps its domain convention (record types uppercase).
- **Canonical versus aliases:** every survivor ships a normaliser (`git rev-parse`, Docker's familiar/normalised names, `nix flake metadata`, purl's sorted qualifiers). Aliases are cheap when the expansion is shown, and poison when it's invisible.
- **When hierarchy is right:** when each left segment is an authority that delegates the right-hand namespace, or when it changes the *meaning* of what follows (scheme, phase). **When it's wrong:** for independent attributes (family, resolver, transport). Forcing an order onto them invents precedence, and the grammar then grows "may appear once" rules to fake set semantics.

## 5. What this suggests for netcheck (candidates, not decisions)

The current grammar uses `:` for two kinds of edge: entering a phase (scope) and adding a facet. "A dimension appears once per part" is a sign that the facets are really a **set keyed by dimension**, with the key inferred from the value.

- **One scope edge.** The first `:` enters a phase, and everything after it is an unordered facet set (`dns:cf:v4` ≡ `dns:v4:cf`), printed in one canonical dimension order.
- **Inferred keys need collision rules.** Reserve an explicit `dim=value` long form (`provider=cf`) as canonical, keep bare values as aliases, and make ambiguity an error.
- **Don't overload `( )`.** Alternatives within a dimension and a phase's parameters are two different kinds of thing. Record types could simply be another facet dimension of `dns`.
- **Shell safety is a hard constraint.** `(`, `)`, `[`, `{`, `|`, `!`, `?`, `*`, a leading `#`, a leading `~` and a leading `=` (zsh) all bite when unquoted. `:` `,` `.` `/` `@` `+` `-` `_` `%`, and `=` when it isn't leading, are safe. A triage tool is typed under stress, so the common paths shouldn't need quotes.
- **Free alternation:** if separate arguments mean union, the shell's own brace expansion (`dns:{A,AAAA}`) gives alternation for free.
- **`..` carries prior meanings** (jq recursive descent, git ranges, parent directory). An inclusive range over a total order is fine if stated once and echoed at `-v`.
- **Postfix modifiers like `dns+` are fine.** Keep `+` meaning exactly one thing, and reserve `@` for a future target slot that swallows the rest (`reach:v6@2606:4700::1111`), which avoids brackets.

## Principles to carry forward

1. One sigil, one edge kind.
2. Hierarchy only where the left changes the meaning of the right (phase); everything else is a facet.
3. Facets are a set: order-free on input, one canonical order on output.
4. Bare-value aliases need a `key=value` canonical form and a hard error on ambiguity.
5. Separate identity from parameters (RFC 8141 r/q/f; `@digest` vs `:tag`).
6. A value that can contain separators goes last and swallows the rest.
7. Common selectors must survive bash/zsh/fish unquoted: no `()[]{}|!?*#` on the common path.
8. Shell brace expansion gives alternation for free, if separate arguments mean union.
9. Don't borrow sigils with strong prior meanings (`..`, `~`, `#`) unless the meaning matches.
10. Structure is case-insensitive with a lowercase canonical form; payload keeps its convention (record types uppercase).
11. Every alias expands visibly: print the canonical selector.
12. When you need set algebra, graduate to a real expression language (jj revsets, PromQL), not more sigils.

# nis2-pulse

A single-binary Go CLI that checks a domain's external network and cryptographic hygiene — DNS, email authentication, TLS, and routing — and links each finding to the underlying RFCs, the EU NIS2 Directive (2022/2555), and Portugal's Decreto-Lei 125/2025.

---

## Why this exists

With the EU NIS2 Directive and Portugal's Decreto-Lei 125/2025 coming into force, SMEs, municipal teams, and the IT consultants who support them kept running into the same practical gap: before touching internal policies or hiring auditors, how do you quickly check what the public internet already sees about your domain's email, DNSSEC, TLS, and BGP routing — without installing agents on servers or getting handed a meaningless "compliance percentage"?

`nis2-pulse` was built to answer that concrete technical question in one static binary: collect verifiable external evidence, explain in plain Portuguese or English why each gap matters and how to fix it, and show exact verbatim quotes from the RFCs and legal texts so nothing has to be taken on faith.

---

## What it does — and what it does NOT do

**What it does:**
- Runs **passive checks by default** (public DNS + RIPEstat routing/RPKI), touching zero target servers.
- Runs **opt-in active checks (`--active`)** against your own domains (or with owner consent) to inspect TLS versions/ciphers, certificates, HSTS/CSP headers, MTA-STS policies, and MX STARTTLS/DANE.
- Produces **Portuguese (`--format md`) or English (`--format md --lang en`) reports** with a 0–100 hygiene indicator per area, verification commands, and verbatim standard/legal citations.
- Compares a list of supplier domains passively (`suppliers`), monitors domains for regressions with `ntfy` alerts (`watch`), checks upstream standards/legal sources for changes (`sources check`), and runs scheduled jobs continuously (`serve`).

**What it does NOT do:**
> **Not an audit and not a certification.** `nis2-pulse` collects externally observable technical evidence (DNS, email authentication, transport security). It cannot measure processes, supply-chain management, training or internal controls, so it never reports a "compliance percentage". Findings are *evidence related to* technical measures. It does not decide whether a domain's owner is covered by NIS2 or Decreto-Lei 125/2025.

**Status & known limitations (`v0.1.0`, 2026-12-18):** first tagged pre-release; passive and active checks, bilingual reports, `suppliers`, `watch`, `sources check`, and `serve` are complete and tested; all 48 cited official documents have been read and cross-checked (`SourcesCheckedAt: 2026-12-11`), and report readability has been reviewed.
- **Not reviewed by a lawyer.** Legal framing, plain-language explanations, and check-to-provision mappings remain the project's own reading.
- **Always-on `serve` mode:** running continuously in Docker for 3 weeks; the first automatic 30-day `sources check` cycle completes on 2026-12-27; documents that block programmatic downloads are listed for manual checking.
- **DNSSEC key tag 0:** verified in code and unit tests only (no live test zone with key tag 0).

---

## Quickstart & Usage

New here? Read the [quick check guide](docs/quick-check-guide.md) ([em português](docs/guia-verificacao-rapida.pt.md)); every flag is in the [command reference](docs/cli-reference.md).

### Install

Download the static binary for your platform (`linux_amd64`, `linux_arm64`, `darwin_arm64`, `darwin_amd64`) and `SHA256SUMS` from [GitHub Releases](https://github.com/AndreFMSantos/NIS2-Pulse/releases). Each archive includes `LICENSE`, `README.md`, and both quick-check guides (`docs/quick-check-guide.md`, `docs/guia-verificacao-rapida.pt.md`). `make dist` builds them into `dist/`.

### Build from source

```bash
make test lint build
./bin/nis2-pulse version
```

### Common commands

```bash
nis2-pulse scan example.com            # JSON on stdout (passive only)
nis2-pulse scan example.com --resolver 9.9.9.9
nis2-pulse scan example.com --dkim-selector selector1,selector2

# Subdomain mail setups cannot be enumerated from DNS, so name them (relative or full, max 20)
nis2-pulse scan example.com --subdomain blog,mail.blog

nis2-pulse scan example.com --active                 # also TLS, cert, headers, MTA-STS, STARTTLS (own domains or owner consent)
nis2-pulse scan example.com --active --ehlo-name scanner.example.org
nis2-pulse scan example.com --no-routing            # skip RIPEstat queries
nis2-pulse scan example.com --format md              # Markdown report in Portuguese (default report language)
nis2-pulse scan example.com --format md --lang en    # same report in English
nis2-pulse scan example.com --format md --entity public --reg2690 no   # filter legal references to declared entity

nis2-pulse suppliers suppliers.txt --format md       # passive comparative report across up to 50 suppliers
nis2-pulse watch --ntfy-url-file ~/.config/nis2-pulse/ntfy-url example.pt
nis2-pulse serve --config instance.json              # scheduled multi-domain watch + sources check
```

### Example output

Excerpt from `nis2-pulse scan example.com --format md --lang en` (passive):

```markdown
## Summary by area

| Area | Note (0–100) | With verdict | Failures | Warnings | No verdict |
|---|---|---|---|---|---|
| Email | 98 | 8 of 11 | 0 | 1 | 3 |
| DNS | 98 | 4 of 4 | 0 | 1 | 0 |
| Transport (TLS and HTTP) | n/a | 0 of 4 | 0 | 0 | 4 |
| Routing (BGP/RPKI) | 100 | 1 of 1 | 0 | 0 | 0 |

### CAA records

Warning · `dns.caa.present` · severity low · Who fixes it: the organisation itself

**Detail:** `no CAA record: any certificate authority may issue certificates for this domain`
**How to verify:** `dig +short CAA example.com`
```

---

## What gets checked

| Check | Findings | Tier |
|---|---|---|
| Mail profile (RFC 5321 §5.1, RFC 7505, RFC 2181 §10.3) | `email.mx.profile` / `.resolves` (every MX host has an address and is not an alias) | passive |
| SPF (RFC 7208) | `email.spf.present` / `.policy` / `.lookups` / `.ip4` / `.nullmx` (info: ip4/ip6 terms that match no address of the domain or its MX hosts) | passive |
| Mail of named subdomains (RFC 2181 §10.3) | `email.subdomains.mx` (needs `--subdomain`; the MX hosts of each subdomain must resolve) | passive |
| DKIM (RFC 6376) | `email.dkim.key` / `.strength` (needs `--dkim-selector`) | passive |
| DMARC (RFC 9989) | `email.dmarc.present` / `.policy` / `.enforcement` / `.reporting` | passive |
| DNSSEC chain (RFC 4033-4035) | `dns.dnssec.chain` / `.algorithm` / `.expiry` | passive |
| CAA (RFC 8659) | `dns.caa.present` / `.issue` / `.iodef` | passive |
| MTA-STS record (RFC 8461) | `email.mtasts.record` | passive |
| TLS-RPT (RFC 8460) | `email.tlsrpt.record` | passive |
| TLS versions and cipher suites (RFC 8996, 7568, 9846, 10015) | `transport.tls.legacy` / `.modern` / `.weakciphers` / `.discouraged` / `.forwardsecrecy` / `.inventory` / `.service` | **active** (`--active`) |
| MTA-STS policy (RFC 8461) | `email.mtasts.fetch` / `.mode` / `.mx` / `.maxage` | **active** (`--active`) |
| Certificate of `<domain>:443` (RFC 5280, 9525) | `transport.cert.service` / `.chain` / `.hostname` / `.validity` / `.lifetime` / `.key` / `.signature` / `.inventory` | **active** (`--active`) |
| HTTP redirect, HSTS and CSP headers (RFC 6797) | `transport.http.redirect` / `transport.hsts.header` / `transport.csp.header` / `transport.http.service` | **active** (`--active`) |
| DANE TLSA records of the MX hosts (RFC 7672, 6698) | `email.dane.tlsa` / `.params` | passive |
| STARTTLS on the MX hosts (RFC 3207) and DANE match | `email.starttls.service` / `.offered` / `.tls` / `.cert`, `email.dane.match` | **active** (`--active`) |
| Routing of the domain's and MX hosts' addresses: origin AS, RPKI origin validation (RFC 6811), approximate geolocation | `routing.origin` / `routing.rpki.roa` / `routing.geo` | passive, queries RIPEstat |

DKIM selectors cannot be listed from DNS, so pass them via `--dkim-selector` (repeat or comma-separated, max 10); without one, DKIM is `unknown`, never a failure. Look in the `s=` tag of a `DKIM-Signature` email header from the domain.

---

## Reports, Monitoring & Technical Details

- **Markdown reports & legal framing:** Per-area 0–100 hygiene scoring, Annex A deduplicated citations verified by `make check-sources`, untrusted DNS/header sanitization, bilingual message catalogs, `--entity` / `--reg2690` filtering, and the `suppliers` comparative report are documented in [docs/reports-and-legal-framing.md](docs/reports-and-legal-framing.md).
- **Monitoring, `serve`, routing & safeguards:** `watch` regression rules and `ntfy` secret handling, systemd/Docker setup (`contrib/systemd/`, `contrib/docker/`), `sources check`, RIPEstat routing checks, and the active-probe safeguards (including private-IP blocking and byte-by-byte SMTP reads) are documented in [docs/operations-and-safety.md](docs/operations-and-safety.md).

---

## Scope, Safety Model & Legal Note

| Tier | What it does | How it is enabled |
|---|---|---|
| Passive | Public data only: DNS and public registries such as RIPEstat (`--no-routing` skips it) | default |
| Active | Direct connections to the target's own servers (TLS, HTTP, SMTP) | `--active` |

Never: port scanning or any attempt to exploit a flaw. Passive mode touches only public DNS and registries; `--active` connects directly to the target's servers (leaving entries in their logs) and is recommended only for domains you own or when the owner consents.

**Legal summary (our reading, not legal advice, not reviewed by a lawyer):** Art. 8-A of the Portuguese Cybercrime Law (Law 109/2009), added by Art. 7 of Decree-Law 125/2025, sets narrow conditions for non-punishability with owner consent or strict vulnerability-disclosure rules, and is **not** a general permission to test; Portuguese law also reaches cross-border acts (Art. 27), and CERT.PT's own-initiative power (Art. 22(3)(i)) does not apply to users of this tool. If you believe you have found a vulnerability in someone else's system, CNCS Technical Instruction 01/2026 on coordinated vulnerability disclosure applies to anyone who identifies one: report it immediately to the affected entity and without delay to CERT.PT, through the channel CERT.PT indicates, and make it public only as CERT.PT indicates (by default after 90 days for software, 180 for hardware, counted from that report). Read the full legal note in [docs/reports-and-legal-framing.md](docs/reports-and-legal-framing.md#legal-note-full-text).

---

## Dependencies & License

Minimal and justified. DNS wire format and DNSSEC signature verification use `codeberg.org/miekg/dns` (v2); the DNSSEC chain walk is implemented in this project.

AGPL-3.0, see [LICENSE](LICENSE).

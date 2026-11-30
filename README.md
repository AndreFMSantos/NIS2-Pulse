# nis2-pulse

External network-surface and cryptographic-hygiene checker for domains, with references to the EU
NIS2 Directive (2022/2555) and Portugal's Decreto-Lei 125/2025. It does not decide whether a
domain's owner is covered by them. Single static Go binary.

> **Not an audit and not a certification.** nis2-pulse collects externally observable
> technical evidence (DNS, email authentication, transport security). It cannot measure
> processes, supply-chain management, training or internal controls, so it never reports
> a "compliance percentage". Findings are *evidence related to* technical measures.

**Status:** active development, no stable release yet. Implemented: email, DNS, transport and routing checks, PT/EN Markdown
reports, the supplier report, `watch` monitoring with ntfy alerts, the source check and the always-on `serve` mode.

**Known limitations** (as of 2026-11-30):

- **Not reviewed by a lawyer.** The legal framing, the plain-language explanations and the link between a check and a
  provision are the project's reading. A second review of the official texts, article by article, has covered only part
  of the documents the report relies on.
- **Report texts are still being reviewed** for clarity.
- **A replaced RFC is still cited.** RFC 9846 obsoleted RFC 8446 (TLS 1.3). The table below and one TLS detail line still
  name RFC 8446; the new text has not been reviewed against the checks yet.
- **The always-on mode is new.** It has run for a few days on one machine, and the monthly source check has not yet gone
  through a full monthly cycle. Some official documents cannot be downloaded by a program and are listed to be checked
  by hand.

| Check | Findings | Tier |
|---|---|---|
| Mail profile (RFC 5321 §5.1, RFC 7505, RFC 2181 §10.3) | `email.mx.profile` / `.resolves` (every MX host has an address and is not an alias) | passive |
| SPF (RFC 7208) | `email.spf.present` / `.policy` / `.lookups` / `.ip4` (info: ip4/ip6 terms that match no address of the domain or its MX hosts) | passive |
| Mail of named subdomains (RFC 2181 §10.3) | `email.subdomains.mx` (needs `--subdomain`; the MX hosts of each subdomain must resolve) | passive |
| DKIM (RFC 6376) | `email.dkim.key` / `.strength` (needs `--dkim-selector`) | passive |
| DMARC (RFC 9989) | `email.dmarc.present` / `.policy` / `.enforcement` / `.reporting` | passive |
| DNSSEC chain (RFC 4033-4035) | `dns.dnssec.chain` / `.algorithm` / `.expiry` | passive |
| CAA (RFC 8659) | `dns.caa.present` / `.issue` / `.iodef` | passive |
| MTA-STS record (RFC 8461) | `email.mtasts.record` | passive |
| TLS-RPT (RFC 8460) | `email.tlsrpt.record` | passive |
| TLS versions and cipher suites (RFC 8996, 7568, 8446) | `transport.tls.legacy` / `.modern` / `.weakciphers` / `.discouraged` / `.forwardsecrecy` / `.inventory` / `.service` | **active** (`--active`) |
| MTA-STS policy (RFC 8461) | `email.mtasts.fetch` / `.mode` / `.mx` / `.maxage` | **active** (`--active`) |
| Certificate of `<domain>:443` (RFC 5280, 9525) | `transport.cert.service` / `.chain` / `.hostname` / `.validity` / `.lifetime` / `.key` / `.signature` / `.inventory` | **active** (`--active`) |
| HSTS and CSP headers (RFC 6797) | `transport.hsts.header` / `transport.csp.header` / `transport.http.service` | **active** (`--active`) |
| DANE TLSA records of the MX hosts (RFC 7672, 6698) | `email.dane.tlsa` / `.params` | passive |
| STARTTLS on the MX hosts (RFC 3207) and DANE match | `email.starttls.service` / `.offered` / `.tls` / `.cert`, `email.dane.match` | **active** (`--active`) |
| Routing of the domain's and MX hosts' addresses: origin AS, RPKI origin validation (RFC 6811), approximate geolocation | `routing.origin` / `routing.rpki.roa` / `routing.geo` | passive, queries RIPEstat (see below) |


DKIM selectors cannot be listed from DNS, so you supply them (repeat the flag or use commas, at
most 10); without one the DKIM result is `unknown`, never a failure. Find a selector in the `s=`
tag of the `DKIM-Signature` header of a message the domain sent.

### Report (`--format md`)

The Markdown report (Portuguese by default, English with `--lang en`) has a summary table with **one note from 0 to 100
per area** (email, DNS, transport, routing) and **no global note**, then, for every failure or warning, why it
matters, how to fix it, commands to verify it by hand, the **standards behind it with verbatim quotes** and, for
findings about cryptography, the legal provision the evidence relates to.

Each item to fix keeps to the problem, the fix and how to verify it, followed by one line with the identifiers of what it
cites. **Annex A**, at the end, holds each technical source, guidance and legal provision **once**, with its quote, our
plain explanation and the items that cite it, in three parts (technical sources, non-binding guidance, legal framing).
The supplier report already kept its framing at the end.

- The note starts at 100 and loses points per failed or doubtful check (fail: critical 40, high 25, medium 12,
  low 5; warn: critical 20, high 12, medium 6, low 2; a finding without severity counts as medium). An area where no
  check reached a verdict shows `n/d`, not a number. It is a hygiene indicator, **not a compliance percentage**.
- Citations are exact phrases. `make check-sources` fetches the RFC texts and fails if a quote or a section number
  is not there. Legal quotes (quotations of Portuguese law stay in Portuguese in the English report; Decreto-Lei 125/2025 art. 27.º n.º 1 al. g); NIS2 art. 21.º n.º 2 al. h); Regulamento de
  Execução (UE) 2024/2690 ponto 9.2 al. a) e ponto 6.7.2 als. k) e l)) were checked by hand against the official texts. The report says that these
  articles frame the evidence and do not mean that an entity complies or fails to comply.
- Legal framing is attached only where an official provision names the subject, read in the official text:
  cryptography (Decreto-Lei 125/2025 art. 27.º n.º 1 al. g); NIS2 art. 21.º n.º 2 al. h); Regulamento de Execução
  (UE) 2024/2690 ponto 9.2 a)), email standards (2024/2690 ponto 6.7.2 k)), DNS and routing security (6.7.2 l)),
  plus the non-binding ENISA guidance that lists SPF, DKIM, DMARC, STARTTLS, DANE, DNSSEC and BGP. Regulation
  2024/2690 applies directly only to the "entidades pertinentes" of its article 1 (DNS, TLD, cloud, CDN, managed
  services, trust services...); the report says so. CAA, geolocation and the mail profile have no provision that
  names them, and get none. CSP is named by no provision either; for public relevant entities in group A it is linked to
  T.PEW, whose criterion names security headers (our reading). We found no provision in the Decree-Law that sets email standards or technical DNS security requirements (it does mention DNS elsewhere, for example in its definitions, in its scope and in domain name registration data: arts. 6(1)(b), 36 and 37 of the annexed regime). No control in annexes III or IV of CNCS Regulation 756/2026 names DNS, DNSSEC or RPKI (art. 8(2) does
  mention DNS service providers), and its annex III (essential and important entities) names no email authentication or HSTS either, but that annex III (mandatory minimum measures,
  art. 30) has control PR.SD-2 on protecting data in transit (Basic level: the measure asks for cryptographic mechanisms
  for access to data considered critical or sensitive, and the verification criterion is technical evidence of them for
  data in transit; High level: all outward data flows and interfaces, according to the data classification), so TLS,
  certificate, HSTS, STARTTLS, MTA-STS and DANE findings cite it; PR.SP-1 at the High level (on critical
  systems, disable unnecessary protocols) is cited by the legacy-TLS finding. No provision names the tool's checks, so the legal framing, and every finding that points to it, says
  that connecting a check to a provision is the project's reading. Annex IV (public relevant entities only, groups B and A) has control T.PEW. Its measure asks for best practices in email and web page security; its verification
  criterion names email authentication, secure protocols and digital certificates on web pages and, for group A, email
  validation and the security headers. The criterion says nothing about encrypting mail in transit, so the STARTTLS,
  MTA-STS and DANE findings cite the measure instead, as an interpretation (it names none of the three). The criterion reads: the SPF, DKIM,
  DMARC, TLS, certificate and (group A) HSTS/CSP findings cite it with the page and say it is for public entities only.
  For annex III the level that applies to an entity comes from its risk matrix, which an external scan cannot know,
  and every reference says so. The report prints the date the legal sources were last checked and warns after 180 days.
- Everything that came from the network (TXT records, headers) is untrusted: it is cleaned, truncated and placed
  in a code span or block that it cannot close, so a hostile domain cannot inject headings, links or HTML.

Each cited standard or legal provision is followed by a plain-language explanation (for law and guidance, also what a scan does and does not show), explained once per report, and the report ends with a glossary of the terms it used. These lines are the project's own wording, not an official translation or legal advice: the quotation and the official source prevail. The detail line of each result is written in the report language too. What the scan observed (DNS records, headers, certificate fields and the short notes next to them) is shown as raw evidence in English, as are errors coming from libraries or the operating system, and the `detail` field of the JSON output. Each detail is one entry in `internal/catalog/message`, with both languages side by side; tests fail when a language is missing, when the two texts do not use the same values, or when a check writes a detail as free text.

### Entity profile (`--entity`, `--reg2690`)

If you do not know the category, or the entity may fit neither value, leave `--entity` out: every reference is then
shown, which does not mean that any of them applies.

Some legal references only apply to certain entities: annex IV (control T.PEW) of CNCS Regulation 756/2026 is for **public relevant entities**; art. 21 of the NIS2 Directive, art. 27 of the regime annexed to Decree-Law 125/2025 and annex III (for example PR.SD-2) are for **essential and important entities** (public relevant entities are, by art. 7(1), neither, and follow arts. 26(7) and 33, which name no cryptography, so nothing replaces art. 27 or the Directive article for them; arts. 55(1) and 56(1) of the regime, which art. 10(2) of the Decree-Law does not list as delayed, name public relevant entities themselves, and art. 33(3), delayed with the rest of art. 33, also subjects them to arts. 55 and 56; art. 55(2)(e), which mentions arts. 27 onwards, is worded for important entities only, and art. 30(1) of the Regulation names the three categories together, so this is our reading); and Implementing Regulation (EU) 2024/2690 only for the entities its article 1 lists. By default the report prints every reference, each with its own caveat. Unless `--reg2690 yes` is declared, every provision of Implementing Regulation (EU) 2024/2690 in the annex also says, under the reference, that the law only binds certain types of entity and that the reader has to confirm whether theirs is one. `--entity eei|public` and `--reg2690 yes|no` filter them. The profile is a **declaration**: the tool cannot know it and does not check it: whether an entity is covered, and in which category, depends on arts. 3, 4, 6 and 7 of the annexed regime, and the qualification is assigned through the procedure of art. 8; the risk matrix is used for the compliance level of essential and important entities, which an external scan cannot know either. The report states the profile used in its notes, and the JSON output echoes it (`profile`) only when given. The findings and scores never change with the profile. The report notes also say that art. 10(2) of the Decree-Law delays the effect of some provisions, among them art. 27(1)-(2) and art. 33, without stating a date. Next to the "mandatory minimum measures" of Regulation 756/2026 they add that its art. 35(1) is without prejudice to that delay, and the supplier report also names art. 28 (supply chain) among the delayed provisions.

### Supplier report (`suppliers`)

`nis2-pulse suppliers suppliers.txt` scans every domain of a list (one per line, `domain` or `domain;name`, `#` for comments, at most 50) and prints **one comparative report**: a table with the note of each area per supplier, the suppliers that need attention first, the findings to fix per supplier, and the suppliers that could not be scanned. `--format json`, `--lang en`, `--no-routing` and `--concurrency 1..8` (default 3) are available.

It is **passive only** (DNS and RIPEstat): there is no `--active`, because the checks that connect to a server need the owner's permission. So the Transport area is always "n/a". There is **no global score**, and the report says what it cannot know (which service the supplier provides, other domains it uses, the contract). It can at most be one input to the supplier assessment that CNCS Regulation 756/2026 asks of essential and important entities (annex III, GR.CA-7, one measure per level: Basic, Substantial and High); it is not the assessment. For public relevant entities the report cites O.PSF (annex IV): in group B it asks for a list of suppliers with access to information systems and incident contacts; group A must also have a supplier security policy that sets how supply chain risk is assessed and the acceptance criteria.

### Monitoring (`watch`) and ntfy alerts

`nis2-pulse watch <domain>` repeats the scan and tells you when something gets **worse**, through a push
notification on an [ntfy](https://ntfy.sh) topic (your own server on the LAN or a VPN works; no hosted service of ours).

```bash
nis2-pulse watch --test-notify --ntfy-url-file ~/.config/nis2-pulse/ntfy-url example.pt   # check the topic works
nis2-pulse watch --ntfy-url-file ~/.config/nis2-pulse/ntfy-url example.pt                # one scan, for cron / a timer
nis2-pulse watch --interval 24h example.pt                                               # loop, stops cleanly on SIGINT/SIGTERM
```

An alert means that something observable from outside got worse. It does not say that there was an incident, significant
or not. For the entities covered by Implementing Regulation (EU) 2024/2690, arts. 3 to 14 set the criteria (among them
financial loss, duration, affected users and unauthorised access), which these scans do not establish, and planned work
can explain a change (art. 3(2) excludes scheduled interruptions and the expected consequences of scheduled
maintenance). A change may still be worth looking into as a suspicious event. This is our reading.

`contrib/systemd/` has a user timer (`nis2-pulse-watch@example.pt.timer`, daily, no root); the unit files were checked
with `systemd-analyze verify` but not run under systemd.

- **What is news.** Only a change for the worse compared with the last scan (a finding whose penalty in the area note
  grew, or a new failing finding). An unchanged failure is not repeated (see reminders below); a fix is not notified unless `--notify-resolved`.
  The first scan, and the first one after switching between passive and `--active`, is a silent baseline. Checks that
  only exist because the tool was upgraded join the baseline instead of alerting. A check that stops producing a verdict
  is reported only after 3 scans in a row, once. Three scans in a row that cannot run (resolver down, domain gone) give
  one alert; the old state is kept.
- **Reminders (off by default).** With `--remind-days N` (1 to 365) the failures still open are sent again every N days,
  under "still open". Only failures, not warnings, and also a failure that can no longer be seen. Nothing open means no
  message. The clock starts at the baseline, or at the first run with the option, and counts calendar days (UTC), so a
  timer that runs a few minutes early does not lose a day. A reminder due together with a change travels in the same
  notification.
- **Delivery before memory.** The state is saved only after the notification was delivered; if ntfy is down, the same
  change is notified at the next run.
- **The topic URL is a secret.** It comes from `NIS2_PULSE_NTFY_URL` or `--ntfy-url-file` (a URL as an argument is
  refused: it would show in the process list), is never printed or logged (errors show the host only), and a URL file that
  other users can read gets a warning. Credentials in the URL (`https://user:pass@host/topic`, or `https://:tk_token@host/topic`)
  are sent as basic authentication.
- **What the notification contains.** Identifiers, catalog titles and fixed words, never DNS or HTTP text from the audited
  domain. Redirects from the ntfy server are not followed. The destination is chosen by the operator, so it may be a private
  address; the public-address rule of the scanner does not apply to it.
- **State.** One JSON file per domain in `$XDG_STATE_HOME/nis2-pulse` (default `~/.local/state/nis2-pulse`), mode 0600 in a
  0700 directory, written atomically. A damaged, foreign or newer file stops the command (exit 1) and is never overwritten.
- **Politeness.** `--interval` is at least 1h, and at least 6h with `--active` (which connects directly to the target's servers; recommended only with owner consent).

### Always-on instance (`serve`) and the source check

`nis2-pulse sources check` tells you whether the documents the report relies on have changed since they were verified.
It downloads each one again and compares it with the reference built into the program (web pages by their visible text),
asks the RFC Editor whether an RFC was obsoleted or updated since then, and looks for the quoted phrases in an RFC text
that changed. A download that fails, or that returns something else than the document, is "not checked", never
"unchanged". What a program cannot fetch (pages that need a browser) is listed to be looked at by hand. It **only
notifies**: the reference hashes, the quotes and the "sources checked on" date change in a commit, after somebody has
read what changed (`tools/gensources` rebuilds the list from a verified document library, which is **not part of this
repository**). It says that a file changed, not what changed in it.

`nis2-pulse serve --config instance.json` runs, in one process, the `watch` of several domains (each with its own
period and options) and the source check every `sources_every_days`. Jobs run one at a time, a failing domain does not
stop the others, and the schedule is kept in `<state_dir>/serve/schedule.json`, so a restart neither repeats nor skips a
job. Without an ntfy URL it only logs what it would send, **and the memory of the monitor still advances**: a change seen
during such a trial run is not sent again later. If the process or the machine stops, or the machine is suspended,
nothing warns you: the sign is the missing monthly summary.

`contrib/docker/` has a `Dockerfile` (static binary on an empty image), an example compose file (no published ports,
non-root user, read-only file system) and an example configuration. The example uses Docker's `json-file` log driver,
whose logs are **deleted when the container is recreated**, for example by an update; with an ntfy URL configured,
`serve` prints nothing at start-up, so the new log stays empty until a job runs. On a host with systemd, `logging:
{ driver: journald, options: { tag: nis2-pulse } }` keeps the lines in the system journal, within the journal's own
retention limits; read them with `journalctl CONTAINER_TAG=nis2-pulse`.

### Routing check and RIPEstat

The routing check never connects to the audited servers. It resolves the A/AAAA records of the domain
and of its MX hosts (at most 10 hosts and 12 public addresses) and asks **RIPEstat**
(`stat.ripe.net`, run by the RIPE NCC) which prefix and origin AS announce each address, whether the
RPKI authorises that origin, and which country a MaxMind GeoLite database associates with it.
RIPEstat is a third party: it learns the public addresses, ASNs and prefixes of the domain, nothing
else. Addresses that are not public are never sent, and `--no-routing` turns the check off, in which
case nothing is sent and the three findings are `unknown`.

- `routing.rpki.roa` is `fail` (high) when a covering ROA exists but does not authorise the origin
  (`invalid_asn`, or `invalid_length` when the announcement is more specific than the ROA allows),
  `warn` (low) when no ROA covers the prefix, `pass` when every origin is valid. The ROA is created
  by whoever holds the prefix, usually the network or hosting provider, so the finding says
  `fixer: provider`. If any lookup fails the result is `unknown`, never `pass`.
- `routing.origin` and `routing.geo` are informative. Geolocation is approximate (anycast addresses
  have no location) and says nothing about where data is stored.
- The client is `internal/ripestat`: it accepts only well-formed IPs, ASNs and prefixes, never follows
  redirects, limits the response size and retries a transient failure once.

### Active checks and their safeguards

Five checks are active: the MTA-STS policy fetch, the TLS probe (versions and cipher suites), the certificate inspection, the HTTP security headers and STARTTLS on the MX hosts.
The TLS probe sends a hand-built ClientHello (`internal/tlsprobe`), because Go's `crypto/tls` never
offers SSLv3, export, NULL or anonymous suites and so can never detect them. It reads only the
server's first answer (ServerHello or alert) and closes: it never completes a handshake, sends no
application data and makes no trust decision. It asks per protocol version with every suite of
the IANA registry on offer, removes the suite the server picks and asks again, so a normal server
takes about 20 sequential connections (budget: 150, 20 ms pause between probes). A scan that cannot
finish never reports a pass.

By default, `nis2-pulse` runs in **passive mode**: it only queries public DNS and public registries
such as RIPEstat, opening zero connections to the target's servers. Active checks open direct
TLS, HTTP, and SMTP connections to servers named by the audited domain's DNS (leaving entries in
their logs), so they only run when `--active` is passed. The flag enforces no technical ownership
check; because it contacts the target's infrastructure directly, using `--active` is recommended
only for domains you own or when the owner agrees. Even then:

- an MTA-STS check connects only when the domain publishes the matching record (exactly one
  `_mta-sts` TXT record and at least one MX), and makes a single request; the TLS probe, the
  certificate inspection and the header check connect only to `<domain>:443` (the header check makes
  one GET and never reads the body);
- the STARTTLS check connects only to the MX hosts the domain publishes (at most ten, one connection
  each, one after the other; none for a domain without MX or with a null MX). It sends EHLO,
  STARTTLS, the TLS handshake and QUIT, and **never** MAIL, RCPT, DATA, VRFY, EXPN or AUTH, so no
  mail is created and no address is probed. Replies are read byte by byte so nothing a hostile
  server appends after "220 Go ahead" is swallowed. Many ISPs and clouds block outbound port 25:
  that gives `unknown`, never a verdict. The announced EHLO name is `nis2-pulse.invalid`; change it
  with `--ehlo-name`. MX hosts may belong to a mail provider: the connection is the same as any
  sending mail server makes, but state it in your authorisation;
- the certificate inspection is the only place where Go's certificate verification is switched off
  (`internal/certinspect`), so that expired or self-signed certificates can be read; the chain is
  then verified in our own code and the outcome is always reported. A test fails if any other file
  mentions the option;
- every connection (HTTP and raw TCP) resolves names through the scan's resolver and **refuses to
  connect if any address is not public** (loopback, private, link-local such as the 169.254.169.254 cloud
  metadata address, CGNAT, documentation ranges), so a hostile DNS cannot aim the tool at
  internal services;
- it never follows redirects, never skips certificate verification (a bad certificate is itself
  a finding), requires TLS 1.2+, ignores proxy variables and bounds response size and time.

```bash
nis2-pulse scan example.com            # JSON on stdout
nis2-pulse scan example.com --resolver 9.9.9.9
nis2-pulse scan example.com --dkim-selector selector1,selector2

# the mail setup of subdomains cannot be listed from DNS, so name them (relative or full, at most 20; nothing is guessed)
nis2-pulse scan example.com --subdomain blog,mail.blog
nis2-pulse scan example.com --active                 # also TLS, certificate, headers, MTA-STS, STARTTLS (connects directly to target: own domains, or with the owner's consent)
nis2-pulse scan example.com --active --ehlo-name scanner.example.org
nis2-pulse scan example.com --no-routing            # do not query RIPEstat
nis2-pulse scan example.com --format md              # human report in Portuguese (JSON is the default)
nis2-pulse scan example.com --format md --lang en    # the same report in English
nis2-pulse scan example.com --format md --entity public --reg2690 no   # show only the legal references that apply to the declared entity
```

Notes on DNSSEC: queries use the CD bit and the chain is validated here, so a broken chain
is reported at the exact link instead of as SERVFAIL. A missing DS is reported as an
unsigned delegation without NSEC/NSEC3 proof. The IANA root trust anchors are compiled in;
after a root KSK rollover a new release is needed (until then the result is `unknown`).

## Scope and safety model

| Tier | What it does | How it is enabled |
|---|---|---|
| Passive | Public data only: DNS and public registries such as RIPEstat (`--no-routing` skips it) | default |
| Active | Direct connections to the target's own servers (TLS, HTTP, SMTP) | `--active` |

Never: port scanning or any attempt to exploit a flaw. Passive mode touches only public DNS
and registries; `--active` connects directly to the target's servers and is recommended only for
domains you own or when the owner consents.

**Legal note (our reading, not legal advice, not reviewed by a lawyer).** Active checks are meant for your own domains
or for use with the owner's consent. Art. 8-A of the Portuguese Cybercrime Law (added by art. 7 of Decree-Law 125/2025)
makes some acts not punishable, and only for the crimes of illegitimate access and illegitimate interception: with the
consent of the owner or administrator of the system (the text keeps a duty to notify the vulnerabilities found), or
without it only if all of its conditions are met, among them immediate notice to the owner and to the national
cybersecurity authority. It is not a general permission to test, and it says nothing about other countries' laws. The
text we read does not say whether the ordinary connections this tool makes fall under those crimes at all. The power to
run non-intrusive analyses on its own initiative, in art. 22(3)(i) of the annexed regime, belongs to CERT.PT, not to
users of this tool.

## Build

```bash
make test lint build
./bin/nis2-pulse version
```

## Dependencies

Minimal and justified. DNS wire format and DNSSEC signature verification use
`codeberg.org/miekg/dns` (v2); the DNSSEC chain walk is implemented in this project.

## License

AGPL-3.0, see [LICENSE](LICENSE).

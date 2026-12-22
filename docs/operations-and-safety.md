# nis2-pulse — Monitoring, Always-On Mode & Technical Safeguards

Detailed documentation of `watch`, `serve`, `sources check`, routing checks via RIPEstat, active probes, and DNSSEC validation moved out of the top-level [README](../README.md).

---

## Monitoring (`watch`) and ntfy alerts

`nis2-pulse watch <domain>` repeats the scan and tells you when something gets **worse**, through a push notification on an [ntfy](https://ntfy.sh) topic (your own server on the LAN or a VPN works; no hosted service of ours).

```bash
nis2-pulse watch --test-notify --ntfy-url-file ~/.config/nis2-pulse/ntfy-url example.pt   # check the topic works
nis2-pulse watch --ntfy-url-file ~/.config/nis2-pulse/ntfy-url example.pt                # one scan, for cron / a timer
nis2-pulse watch --interval 24h example.pt                                               # loop, stops cleanly on SIGINT/SIGTERM
```

An alert means that something observable from outside got worse. It does not say that there was an incident, significant or not. For the entities covered by Implementing Regulation (EU) 2024/2690, arts. 3 to 14 set the criteria (among them financial loss, duration, affected users and unauthorised access), which these scans do not establish, and planned work can explain a change (art. 3(2) excludes scheduled interruptions and the expected consequences of scheduled maintenance). A change may still be worth looking into as a suspicious event. This is our reading.

`contrib/systemd/` has a user timer (`nis2-pulse-watch@example.pt.timer`, daily, no root); the unit files were checked with `systemd-analyze verify` but not run under systemd.

- **What is news.** Only a change for the worse compared with the last scan (a finding whose penalty in the area note grew, or a new failing finding). An unchanged failure is not repeated (see reminders below); a fix is not notified unless `--notify-resolved`. The first scan, and the first one after switching between passive and `--active`, is a silent baseline. Checks that only exist because the tool was upgraded join the baseline instead of alerting. A check that stops producing a verdict is reported only after 3 scans in a row, once. Three scans in a row that cannot run (resolver down, domain gone) give one alert; the old state is kept.
- **Reminders (off by default).** With `--remind-days N` (1 to 365) the failures still open are sent again every N days, under "still open". Only failures, not warnings, and also a failure that can no longer be seen. Nothing open means no message. The clock starts at the baseline, or at the first run with the option, and counts calendar days (UTC), so a timer that runs a few minutes early does not lose a day. A reminder due together with a change travels in the same notification.
- **Delivery before memory.** The state is saved only after the notification was delivered; if ntfy is down, the same change is notified at the next run.
- **The topic URL is a secret.** It comes from `NIS2_PULSE_NTFY_URL` or `--ntfy-url-file` (a URL as an argument is refused: it would show in the process list), is never printed or logged (errors show the host only), and a URL file that other users can read gets a warning. Credentials in the URL (`https://user:pass@host/topic`, or `https://:tk_token@host/topic`) are sent as basic authentication.
- **What the notification contains.** Identifiers, catalog titles and fixed words, never DNS or HTTP text from the audited domain. Redirects from the ntfy server are not followed. The destination is chosen by the operator, so it may be a private address; the public-address rule of the scanner does not apply to it.
- **State.** One JSON file per domain in `$XDG_STATE_HOME/nis2-pulse` (default `~/.local/state/nis2-pulse`), mode 0600 in a 0700 directory, written atomically. A damaged, foreign or newer file stops the command (exit 1) and is never overwritten.
- **Politeness.** `--interval` is at least 1h, and at least 6h with `--active` (which connects directly to the target's servers; recommended only with owner consent).

---

## Always-on instance (`serve`) and the source check

`nis2-pulse sources check` tells you whether the documents the report relies on have changed since they were verified. It downloads each one again and compares it with the reference built into the program (web pages by their visible text), asks the RFC Editor whether an RFC was obsoleted or updated since then, and looks for the quoted phrases in an RFC text that changed. A download that fails, or that returns something else than the document, is "not checked", never "unchanged". What a program cannot fetch (pages that need a browser) is listed to be looked at by hand. It **only notifies**: the reference hashes, the quotes and the "sources checked on" date change in a commit, after somebody has read what changed (`tools/gensources` rebuilds the list from a verified document library, which is **not part of this repository**). It says that a file changed, not what changed in it.

`nis2-pulse serve --config instance.json` runs, in one process, the `watch` of several domains (each with its own period and options) and the source check every `sources_every_days`. Jobs run one at a time, a failing domain does not stop the others, a first failed scan is tried again after an hour (so a machine that wakes before its network does not lose a day), and the schedule is kept in `<state_dir>/serve/schedule.json`, so a restart neither repeats nor skips a job. Without an ntfy URL it only logs what it would send, **and the memory of the monitor still advances**: a change seen during such a trial run is not sent again later. If the process or the machine stops, or the machine is suspended, nothing warns you: the sign is the missing monthly summary.

`contrib/docker/` has a `Dockerfile` (static binary on an empty image), an example compose file (no published ports, non-root user, read-only file system) and an example configuration. The example uses Docker's `json-file` log driver, whose logs are **deleted when the container is recreated**, for example by an update; with an ntfy URL configured, `serve` prints nothing at start-up, so the new log stays empty until a job runs. On a host with systemd, `logging: { driver: journald, options: { tag: nis2-pulse } }` keeps the lines in the system journal, within the journal's own retention limits; read them with `journalctl CONTAINER_TAG=nis2-pulse`.

---

## Routing check and RIPEstat

The routing check never connects to the audited servers. It resolves the A/AAAA records of the domain and of its MX hosts (at most 10 hosts and 12 public addresses) and asks **RIPEstat** (`stat.ripe.net`, run by the RIPE NCC) which prefix and origin AS announce each address, whether the RPKI authorises that origin, and which country a MaxMind GeoLite database associates with it. RIPEstat is a third party: it learns the public addresses, ASNs and prefixes of the domain, nothing else. Addresses that are not public are never sent, and `--no-routing` turns the check off, in which case nothing is sent and the three findings are `unknown`.

- `routing.rpki.roa` is `fail` (high) when a covering ROA exists but does not authorise the origin (`invalid_asn`, or `invalid_length` when the announcement is more specific than the ROA allows), `warn` (low) when no ROA covers the prefix, `pass` when every origin is valid. The ROA is created by whoever holds the prefix, usually the network or hosting provider, so the finding says `fixer: provider`. If any lookup fails the result is `unknown`, never `pass`.
- `routing.origin` and `routing.geo` are informative. Geolocation is approximate (anycast addresses have no location) and says nothing about where data is stored.
- The client is `internal/ripestat`: it accepts only well-formed IPs, ASNs and prefixes, never follows redirects, limits the response size and retries a transient failure once.

---

## Active checks and their safeguards

Six checks are active: the MTA-STS policy fetch, the TLS probe (versions and cipher suites), the certificate inspection, the HTTP security headers, the HTTP-to-HTTPS redirect check, and STARTTLS on the MX hosts. The TLS probe sends a hand-built ClientHello (`internal/tlsprobe`), because Go's `crypto/tls` never offers SSLv3, export, NULL or anonymous suites and so can never detect them. It reads only the server's first answer (ServerHello or alert) and closes: it never completes a handshake, sends no application data and makes no trust decision. It asks per protocol version with every suite of the IANA registry on offer, removes the suite the server picks and asks again, so a normal server takes about 20 sequential connections (budget: 150, 20 ms pause between probes). A scan that cannot finish never reports a pass.

By default, `nis2-pulse` runs in **passive mode**: it only queries public DNS and public registries such as RIPEstat, opening zero connections to the target's servers. Active checks open direct TLS, HTTP, and SMTP connections to servers named by the audited domain's DNS (leaving entries in their logs), so they only run when `--active` is passed. The flag enforces no technical ownership check; because it contacts the target's infrastructure directly, using `--active` is recommended only for domains you own or when the owner agrees. Even then:

- an MTA-STS check connects only when the domain publishes the matching record (exactly one `_mta-sts` TXT record and at least one MX), and makes a single request; the TLS probe, the certificate inspection and the header check connect only to `<domain>:443` (the header check makes one GET and never reads the body), and the HTTP-to-HTTPS redirect check makes a single unfollowed request to `http://<domain>:80`;
- the STARTTLS check connects only to the MX hosts the domain publishes (at most ten, one connection each, one after the other; none for a domain without MX or with a null MX). It sends EHLO, STARTTLS, the TLS handshake and QUIT, and **never** MAIL, RCPT, DATA, VRFY, EXPN or AUTH, so no mail is created and no address is probed. Replies are read byte by byte so nothing a hostile server appends after "220 Go ahead" is swallowed. Many ISPs and clouds block outbound port 25: that gives `unknown`, never a verdict. The announced EHLO name is `nis2-pulse.invalid`; change it with `--ehlo-name`. MX hosts may belong to a mail provider: the connection is the same as any sending mail server makes, but state it in your authorisation;
- the certificate inspection is the only place where Go's certificate verification is switched off (`internal/certinspect`), so that expired or self-signed certificates can be read; the chain is then verified in our own code and the outcome is always reported. A test fails if any other file mentions the option;
- every connection (HTTP and raw TCP) resolves names through the scan's resolver and **refuses to connect if any address is not public** (loopback, private, link-local such as the 169.254.169.254 cloud metadata address, CGNAT, documentation ranges), so a hostile DNS cannot aim the tool at internal services;
- it never follows redirects, never skips certificate verification (a bad certificate is itself a finding), requires TLS 1.2+, ignores proxy variables and bounds response size and time.

---

## DNSSEC notes

Queries use the CD bit and the chain is validated in this project, so a broken chain is reported at the exact link instead of as SERVFAIL. A missing DS is reported as an unsigned delegation without NSEC/NSEC3 proof. The IANA root trust anchors are compiled in; after a root KSK rollover a new release is needed (until then the result is `unknown`).

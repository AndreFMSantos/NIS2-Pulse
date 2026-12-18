# nis2-pulse: command-line reference

Every flag below is the one printed by `nis2-pulse <command> -h`. The [README](../README.md) shows common use; the safeguards are in [operations-and-safety.md](operations-and-safety.md).

| Command | What it does |
|---|---|
| `scan <domain>` | One scan of a domain. JSON by default, `--format md` for the report |
| `suppliers <file>` | Passive comparison of up to 50 supplier domains |
| `watch <domain>` | Repeats the scan and sends an `ntfy` alert when something gets worse |
| `sources check` | Tells whether the standards and legal documents behind the report have changed |
| `serve --config <file>` | Always-on instance: `watch` for several domains plus the source check |
| `version` | Prints the version |

**Exit codes.** `0` the command completed (findings never change it), `1` runtime failure (resolver unreachable, domain does not exist), `2` usage error. Do not use the exit code to decide whether a domain "passes".

**Flags** may come before or after the domain.

## `scan [flags] <domain>`

| Flag | Meaning | Default |
|---|---|---|
| `--active` | Also run checks that connect directly to the target's servers (TLS, HTTP, SMTP). Only for your own domains or with the owner's consent | off (passive) |
| `--format json\|md` | `json` for programs, `md` for the human report | `json` |
| `--lang pt\|en` | Language of the report, with `--format md` | `pt` |
| `--dkim-selector a,b` | DKIM selectors to check; repeat the flag or separate with commas, at most 10. Without one, DKIM is "no verdict" | none |
| `--subdomain blog,mail.blog` | Subdomains whose MX records to examine (relative or full), at most 20. Subdomains cannot be listed from DNS, so you name them | none |
| `--entity eei\|public` | Kind of entity, to choose the legal references shown. `eei`: essential or important entity; `public`: public relevant entity. It is a declaration: it changes neither findings nor notes | all references |
| `--reg2690 yes\|no` | Whether Implementing Regulation (EU) 2024/2690 covers the entity directly | shown with its own caveat |
| `--resolver host[:port]` | Recursive resolver for DNS queries | `1.1.1.1:53` |
| `--no-routing` | Do not ask RIPEstat (a third party) for ASN, RPKI and geolocation | routing on |
| `--ehlo-name name` | Host name announced to mail servers by the STARTTLS check | `nis2-pulse.invalid` |
| `--timeout duration` | Time limit for every check | each check has its own, normally 10s |

## `suppliers [flags] <file>`

The file has one supplier per line, `domain` or `domain;name`. Blank lines and lines starting with `#` are ignored; a repeated domain keeps the first. The run is always passive.

| Flag | Meaning | Default |
|---|---|---|
| `--format md\|json` | Output format | `md` |
| `--lang pt\|en` | Report language | `pt` |
| `--concurrency n` | Suppliers scanned at the same time, 1 to 8 | `3` |
| `--resolver`, `--no-routing`, `--timeout` | As in `scan` | as in `scan` |

## `watch [flags] <domain>`

| Flag | Meaning | Default |
|---|---|---|
| `--interval duration` | Repeat every interval: at least 1h, at least 6h with `--active`. `0` runs once, for cron or a systemd timer | `0` |
| `--ntfy-url-file path` | File with the `ntfy` topic URL, otherwise the variable `NIS2_PULSE_NTFY_URL`. The URL is never accepted as an argument, because it would show in the process list | none |
| `--test-notify` | Send one test notification and exit | off |
| `--notify-resolved` | Also notify when something gets better | off |
| `--remind-days n` | Repeat the failures still open every n days (1 to 365); `0` turns reminders off | `0` |
| `--lang pt\|en` | Language of the notifications | `pt` |
| `--state-dir path` | Where the last scan is remembered | `$XDG_STATE_HOME/nis2-pulse` or `~/.local/state/nis2-pulse` |
| `--active`, `--dkim-selector`, `--subdomain`, `--ehlo-name`, `--no-routing`, `--resolver`, `--timeout` | As in `scan` | as in `scan` |

## `sources check [flags]`

Downloads again the documents the report relies on and compares them with the references built into the program. It only notifies; changing the references is a commit after somebody has read what changed.

| Flag | Meaning | Default |
|---|---|---|
| `--ntfy-url-file path` | `ntfy` topic URL file, otherwise `NIS2_PULSE_NTFY_URL`. With neither, the summary is only printed | none |
| `--lang pt\|en` | Language of the summary | `pt` |
| `--resolver host[:port]` | Recursive resolver | `1.1.1.1:53` |

## `serve --config <file> [--once]`

Runs the `watch` of several domains, each with its own period, and the source check every `sources_every_days`. `--once` runs what is due and exits. The configuration is JSON; start from [`contrib/docker/instance.example.json`](../contrib/docker/instance.example.json). The Docker and systemd setups are in [operations-and-safety.md](operations-and-safety.md).

# Quick check guide: what the internet sees about your domain

[Versão em português](guia-verificacao-rapida.pt.md).

For a small organisation, or the consultant helping one. About 30 minutes, no installation on any server.

> **This is not an audit and not a certification.** The tool looks only at what anyone can observe from outside: DNS, email authentication, TLS, routing. It cannot see your processes, suppliers, training or internal controls, so it gives no "compliance percentage" and does not decide whether your organisation is covered by NIS2 or Decree-Law 125/2025. The legal framing is the project's own reading and has not been reviewed by a lawyer.

## 1. Get the program

Download the archive for your system from the releases page (`linux_amd64`, `linux_arm64`, `darwin_arm64` for Apple silicon, `darwin_amd64` for Intel Macs), together with `SHA256SUMS`. Check it and unpack it:

```bash
sha256sum -c --ignore-missing SHA256SUMS     # on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf nis2-pulse_*_linux_amd64.tar.gz
./nis2-pulse_*/nis2-pulse version
```

Or build it from source (Go toolchain required): `make build`, then use `./bin/nis2-pulse`.

## 2. Run the passive scan

This only reads public DNS and a public routing registry (RIPEstat). It touches none of your servers. Replace `example.pt` with your domain.

```bash
nis2-pulse scan example.pt --format md --lang en > report.md
```

Use `--lang pt` (the default) for a Portuguese report. Add what only you know:

- `--dkim-selector selector1,selector2`: your mail provider's DKIM selectors. Look in the `s=` tag of the `DKIM-Signature` header of any email you sent. Without it DKIM shows "no verdict", never a failure.
- `--subdomain mail,blog`: subdomains that receive email, because they cannot be listed from DNS.
- `--entity eei` or `--entity public`, and `--reg2690 yes|no`: choose which legal references the report shows. They are a declaration; they change no finding and no note.

## 3. Optionally run the active scan

```bash
nis2-pulse scan example.pt --active --format md --lang en > report-active.md
```

This also connects to your own web and mail servers (TLS, certificate, headers, MTA-STS, STARTTLS) and leaves entries in their logs. **Use it only on systems you own, or with the written consent of their owner, including your mail or hosting provider.** Portuguese law (Art. 8-A of Law 109/2009, added by Art. 7 of Decree-Law 125/2025) does not give a general permission to test other people's systems.

## 4. Read the report

1. **Summary by area.** Each area (email, DNS, transport, routing) has a 0 to 100 hygiene note. It starts at 100 and loses points for each failure or warning. Areas where no check reached a verdict show `n/a`.
2. **Items to fix.** Each one says what is wrong, why it matters, who fixes it (you or your provider), and shows an example and a command to verify the fix.
3. **Start with failures in email and DNS.** Typical first fixes: an SPF record that ends in `-all`, a DMARC policy that is `p=quarantine` or `p=reject` with a reporting address, DNSSEC signed at your registrar, and a CAA record naming your certificate authority.
4. **Annex A.** Sources and legal references, with verbatim quotes you can check yourself.

A "no verdict" line means the check could not decide (a timeout, or a server that was not reachable); it is not a pass.

## 5. Fix, then run it again

After each change, wait for DNS caches to expire and run the same command. Keep the reports: the difference between two dates is the evidence that something got better.

## 6. Keep watching (optional)

```bash
nis2-pulse watch --ntfy-url-file ~/.config/nis2-pulse/ntfy-url --remind-days 30 example.pt
```

sends a push notification through your own [ntfy](https://ntfy.sh) topic when something gets worse. Run it daily from cron or a systemd timer, or use the always-on `serve` mode. See [operations-and-safety.md](operations-and-safety.md).

## 7. Your suppliers (optional)

Put one domain per line (`domain` or `domain;name`) in `suppliers.txt` and run `nis2-pulse suppliers suppliers.txt --format md --lang en`. The result compares up to 50 suppliers, passively, ordered by need, without a global grade.

## If you find a vulnerability in someone else's system

Report it to the affected entity immediately and to CERT.PT without delay, through the channel CERT.PT indicates, and make it public only as CERT.PT indicates (CNCS Technical Instruction 01/2026). See the legal note in [reports-and-legal-framing.md](reports-and-legal-framing.md#legal-note-full-text).

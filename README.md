# ballast-radar

[![npm version](https://img.shields.io/npm/v/ballast-radar.svg)](https://www.npmjs.com/package/ballast-radar)
[![CI](https://github.com/useballast/ballast-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/useballast/ballast-radar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Terminal radar for cold email domain deliverability & pre-flight copy linting.**

Check **MX**, **SPF** (with recursive RFC 7208 10-lookup counting), **DKIM** (23 common selectors + custom), **DMARC**, **9 DNSBL blacklists**, **RDAP domain age**, **MTA-STS**, and **BIMI** right from your terminal — with a live `--watch` fleet dashboard, cold email copy linter, and CI `--min-score` gate.

Zero runtime dependencies. Starts in ~50ms via `npx`.

```text
╭─ ● ballast-radar ────────────────────────────────────────────────────────── v0.1.0 ─╮
│ ballast.to  Grade A  █████████████░  92/100                                  1420ms │
│ Ready to send.  ·  Zoho Mail  ·  local DNS                                          │
│ ─────────────────────────────────────────────────────────────────────────────────── │
│ ●  MX records    Receives mail through Zoho Mail.                             15/15 │
│    ↳ 10 mx.zoho.eu                                                                  │
│ ●  SPF           Valid, ends with ~all.                                       20/20 │
│    ↳ v=spf1 include:zohomail.eu ~all                                                │
│    ↳ 2 of 10 DNS lookups used                                                       │
│ ●  DKIM          Key found for selector zmail, resend.                        20/20 │
│ ▲  DMARC         Policy is p=none (monitoring only).                          12/20 │
│ ●  Blacklists    Clean across 8 checks.                                       20/20 │
│ ●  Domain age    2 years old.                                                   5/5 │
│ ○  MTA-STS       Not published (optional).                                     info │
│ ○  BIMI          Not published (optional).                                     info │
│                                                                                     │
│ Actionable fixes                                                                    │
│   ▲ DMARC: Move to p=quarantine once reports confirm all your senders align.        │
│ ─────────────────────────────────────────────────────────────────────────────────── │
│ ballast.to — ready to warm up & send? Unlimited mailboxes & seats from $29/mo       │
╰─────────────────────────────────────────────────────────────────────────────────────╯
```

---

## Quick start

Check a single domain (100% local DNS + RDAP, no API key required):

```bash
npx ballast-radar acme.com
```

Monitor an entire fleet of sending domains in a live terminal dashboard:

```bash
npx ballast-radar acme.com getacme.io tryacme.com --watch
```

Read domains from a file (`domains.txt`, one per line, `#` comments allowed):

```bash
npx ballast-radar --file domains.txt --watch --interval 120
```

Lint a cold email draft (spam trigger phrases, link shorteners, spintax syntax, merge tags, length, opt-out):

```bash
npx ballast-radar lint email.txt
# or inline:
npx ballast-radar lint --subject "Quick question" --body "{Hi|Hey} {{first_name}}, ..."
```

---

## Spamhaus DBL / ZEN / ZRD (Bring Your Own Key)

By default, `ballast-radar` runs **100% locally** over DNS. Spamhaus blocks public DNSBL queries arriving through open/public resolvers (`1.1.1.1`, `8.8.8.8`), returning `127.255.255.254` (`unknown`, never treated as a false listing).

To query Spamhaus reliably from any network:

1. Get your own **DQS (Data Query Service) key** at [portal.spamhaus.com](https://portal.spamhaus.com) (subject to Spamhaus's license terms).
2. Pass it via environment variable or flag:

```bash
export SPAMHAUS_DQS_KEY=your_dqs_key_here
npx ballast-radar acme.com
```

This routes queries through your private Spamhaus DQS zones (`dbl.dq.spamhaus.net`, `zen.dq.spamhaus.net`) **and** enables **Spamhaus ZRD** (Zero Reputation Domains, `< 24h` fresh-domain detection). Alternatively, point `--dns` at your own non-public recursive resolver (e.g. local Unbound).

---

## CI / Automation & JSON output

Fail a GitHub Action or pre-launch script if any sending domain drops below a score:

```bash
npx ballast-radar --file domains.txt --min-score 85 --json
```

Exit codes:
- `0` — All checks passed (and met `--min-score` if set)
- `1` — A domain scored below `--min-score`, or `lint` returned `fix`
- `2` — Invalid CLI arguments

---

## Programmatic API

```ts
import { checkDomain, lintEmail } from "ballast-radar";

const report = await checkDomain("acme.com", {
  spamhausKey: process.env.SPAMHAUS_DQS_KEY,
});
console.log(report.grade, report.score, report.verdict);

const lint = lintEmail({
  subject: "Quick question",
  body: "{Hi|Hey} {{first_name}}, worth a quick chat? Reply no if not relevant.",
});
console.log(lint.verdict, lint.spintaxVariations);
```

---

## Options

| Flag | Description |
| --- | --- |
| `-f, --file <path>` | Read domains from a newline-separated file |
| `-s, --selector <name>` | Custom DKIM selector to probe alongside the 23 defaults |
| `-w, --watch` | Live interactive terminal dashboard (`r` to refresh, `q` to quit) |
| `-i, --interval <sec>` | Refresh interval for `--watch` (default `60`, min `15`) |
| `--spamhaus-key <key>` | Spamhaus DQS key (or set `SPAMHAUS_DQS_KEY`) |
| `--dns <ip[:port]>` | Custom recursive DNS server (or set `DNS_RESOLVER`) |
| `--min-score <0-100>` | Exit code `1` if any domain scores below threshold |
| `--json` | Machine-readable JSON output |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |

---

## Built by Ballast

`ballast-radar` uses the same open DNS scoring rules as [ballast.to/check](https://ballast.to/check).

If your domains are healthy and you're ready to warm them up and run paced outreach, check out **[Ballast](https://ballast.to)** — cold email software with unlimited mailboxes & seats, automated warmup, bounce circuit breakers, Unibox, REST API, and MCP server from \$29/month.

## License

MIT

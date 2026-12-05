<div align="center">

# 📬 trackify-check

**Find out why your emails land in spam, in one command.**

SPF · DKIM · DMARC · MX · 12 DNS blocklists · a score out of 100 · the exact fix for every problem

[![npm](https://img.shields.io/npm/v/trackify-check?color=ff7a18&label=npm)](https://www.npmjs.com/package/trackify-check)
[![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-ready-2088FF?logo=githubactions&logoColor=white)](#-github-action)

<img src="docs/demo.svg" alt="trackify-check checking SPF, DKIM, DMARC, MX and blocklists for a domain" width="820">

</div>

```bash
npx trackify-check yourcompany.com
```

No install, no API key, no account. Node 18+.

---

## How to run it

You need [Node.js](https://nodejs.org) 18 or newer (the free LTS installer). It comes with `npx`. The first run asks `Ok to proceed? (y)`: type `y`.

<details open>
<summary><b>🍎 Mac</b></summary>

1. Install Node.js: download the macOS installer from [nodejs.org](https://nodejs.org), or run `brew install node` if you use Homebrew.
2. Open **Terminal**: press `⌘ Space`, type `Terminal`, press Enter.
3. Run:

```bash
npx trackify-check yourcompany.com
```

</details>

<details open>
<summary><b>🪟 Windows</b></summary>

1. Install Node.js: download the Windows installer from [nodejs.org](https://nodejs.org).
2. Open **PowerShell** or **Command Prompt** from the Start menu.
3. Run:

```powershell
npx.cmd trackify-check yourcompany.com
```

In PowerShell, plain `npx` may fail with *"running scripts is disabled on this system"*. That is a Windows script policy, not an error in trackify-check. Use `npx.cmd` as above, use Command Prompt, or allow scripts for your user once with `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

</details>

<details open>
<summary><b>🐧 Linux</b></summary>

Install Node.js from your package manager or [nodejs.org](https://nodejs.org), then run `npx trackify-check yourcompany.com` in any terminal.

</details>

**Latest version straight from GitHub:** `npx github:trackify-email/trackify-check yourcompany.com` (on Windows: `npx.cmd github:trackify-email/trackify-check yourcompany.com`).

No terminal? Use the [GitHub Action](#-github-action) below, or the [web version](https://trackify.email/tools/spf-dkim-dmarc-checker).

---

## Why

Since 2024, Gmail, Yahoo and Outlook **reject** email from domains without proper SPF, DKIM and DMARC. Most "why are my emails going to spam?" problems come down to one of these:

- no DMARC record, or a DMARC policy stuck on `p=none`
- **two** SPF records, or more than 10 DNS lookups (SPF silently fails)
- DKIM never turned on in the email provider
- the sending IP sitting on a blocklist

`trackify-check` looks at all of it in a few seconds and tells you what to change.

## What it checks

| Check | What you get |
|---|---|
| **SPF** | Record found, duplicates, `+all` / `?all`, the 10-lookup limit, deprecated `ptr` |
| **DKIM** | Tries 50 common selectors (Google, Microsoft 365, Zoho, Hostinger, SendGrid, Mailgun, Amazon SES, Postmark…), spots revoked keys and wildcard DNS |
| **DMARC** | Policy (`none` / `quarantine` / `reject`), missing `rua` reports, partial `pct` |
| **MX** | Mail servers, and "null MX" domains that can't receive email |
| **Blocklists** | Spamhaus ZEN & DBL, SpamCop, Barracuda, UCEPROTECT, Mailspike, PSBL, SURBL, URIBL and more, for your domain and its mail servers |
| **Score** | 25 points each for SPF, DKIM, DMARC and MX, minus 15 per blocklist listing |

## More commands

**Decode a bounce.** Paste the error your mail server sent back and get the cause and the fix (43 known Gmail, Outlook, Yahoo and generic errors):

```bash
npx trackify-check explain "550 5.7.26 This mail has been blocked because the sender is unauthenticated"
```

**Check your email copy for spam triggers.** Phrases, ALL CAPS, `!!!`, link shorteners, image-only emails:

```bash
npx trackify-check spam --subject "Quick question about your onboarding" --file email.html
```

### Options

| Flag | |
|---|---|
| `--selector <name>` | Extra DKIM selector to try (repeatable) |
| `--no-blacklist` | Skip blocklist lookups |
| `--min-score <n>` | Exit with code 1 if the score is below `n` (CI) |
| `--json` | JSON output for scripts |
| `--file <path>` | Read the bounce or email body from a file (stdin works too) |

## 🤖 GitHub Action

Catch a broken SPF or DMARC record **before** your customers' emails start bouncing. Check your sending domain every day and fail the run if the score drops:

```yaml
# .github/workflows/email-health.yml
name: Email health
on:
  schedule: [{ cron: '0 7 * * *' }]   # every day at 07:00 UTC
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: trackify-email/trackify-check@v1
        with:
          domain: yourcompany.com
          min-score: 85
```

The result appears as a table in the run summary, and the `score` and `grade` outputs can feed later steps (Slack alert, issue, …).

> Some blocklists refuse lookups from cloud networks. Those are reported as "not checked", never as "clean". For a full blocklist check, run the CLI locally or use the [web checker](https://trackify.email/tools/blacklist-checker).

## Use it as a library

```js
import { checkDomain, explainBounce, checkContent } from 'trackify-check';

const report = await checkDomain('yourcompany.com');
console.log(report.score, report.checks.dmarc.title);
```

## Open data

Two datasets you can use in your own projects (MIT):

- [`data/smtp-errors.json`](data/smtp-errors.json): 43 SMTP and bounce errors with match patterns, meaning, causes, fixes and hard/soft type
- [`data/spam-words.json`](data/spam-words.json): spam-trigger phrases by category, plus link shorteners

```js
import errors from 'trackify-check/data/smtp-errors.json' with { type: 'json' };
```

Corrections and new errors are welcome: open a pull request.

## DNS is only half the story

`trackify-check` reads your DNS records. It can't tell you how a **real email** is scored once it reaches the inbox. For that, and other checks that need a server, there are free web tools on [trackify.email](https://trackify.email/tools):

- **[Inbox & Spam Test](https://trackify.email/tools/email-deliverability-test)**: send one email, get its spam score, the real SPF/DKIM/DMARC verdict and Gmail/Yahoo bulk-sender checks
- **[SMTP Test](https://trackify.email/tools/smtp-test)**: check that your SMTP server, port, encryption and login work
- **[DMARC Report Analyzer](https://trackify.email/tools/dmarc-report-analyzer)**: turn DMARC XML reports into a readable dashboard, with free monitoring
- **[SPF](https://trackify.email/tools/spf-record-generator)** and **[DMARC](https://trackify.email/tools/dmarc-record-generator)** record generators

## About Trackify

`trackify-check` is built and maintained by **[Trackify.email](https://trackify.email)**: email open and click tracking with live alerts, a Gmail and Outlook extension, and a desktop app that sends campaigns from your own mailbox, with warm-up and deliverability checks built in.

If this tool saved you time, a ⭐ helps other people find it.

## License

[MIT](LICENSE) © Trackify Email LTD

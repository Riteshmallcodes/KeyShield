# KeyShield 🛡️

**Live tool:** https://riteshmallcodes.github.io/KeyShield/

Scan your code for leaked API keys, tokens and secrets before you ship —
built for vibe coders and developers who build fast with AI tools.

Paste code or drop your project files (including `.env`). KeyShield checks
them **entirely in your browser** and tells you what leaked, how dangerous
it is, and exactly how to fix it.

## Why

AI-built apps leak secrets in predictable ways:

- `VITE_` / `NEXT_PUBLIC_` variables are copied into the JavaScript bundle —
  a secret behind that prefix is readable by every visitor.
- `.env` files get committed to GitHub.
- Supabase `service_role` keys, Stripe `sk_live_` keys and OpenAI keys end
  up hard-coded in frontend code.

One leaked key can mean a drained AI balance, a huge cloud bill, or a
wiped database. KeyShield catches the common cases in seconds.

## Features

- **16 secret patterns** based on the public formats used by gitleaks /
  TruffleHog style scanners (see table below)
- **Frontend-secret trap check** — flags secrets in `VITE_`, `NEXT_PUBLIC_`,
  `REACT_APP_` and `EXPO_PUBLIC_` variables
- **`.env` file warning** when a real env file is included
- **Severity + fix steps** for every finding, in plain English
- **Masked values only** — the full key is never displayed or put in reports
- **Low false positives** — publishable keys (Stripe `pk_`, Supabase
  anon/publishable, Razorpay key ID) and placeholders are ignored
- **Copy / download report**
- **100% private** — no server, no upload, no tracking of your code
- Mobile responsive, dark security-dashboard UI

## What it detects

| Secret | Example format | Severity |
| --- | --- | --- |
| Private key block | `-----BEGIN … PRIVATE KEY-----` | Critical |
| OpenAI API key | `sk-…`, `sk-proj-…` | Critical |
| Anthropic API key | `sk-ant-…` | Critical |
| Google / Gemini / Firebase key | `AIza…` | High |
| AWS access key ID | `AKIA…` | Critical |
| GitHub token | `ghp_…`, `github_pat_…` | Critical |
| Stripe secret / restricted key | `sk_live_…`, `rk_live_…` | Critical |
| Stripe webhook secret | `whsec_…` | High |
| Razorpay key secret | `RAZORPAY_KEY_SECRET=…` | Critical |
| Supabase secret / service_role | `sb_secret_…`, service_role JWT | Critical |
| Slack token | `xoxb-…` | High |
| SendGrid API key | `SG.…` | High |
| npm token | `npm_…` | High |
| Database URL with password | `postgres://user:…@host` | Critical |
| JWT | `eyJ….eyJ….…` | Medium |
| Hard-coded secret assignment | `api_key = "…"` | High |
| Frontend env secret | `VITE_…SECRET=…` | Critical |
| `.env` file included | `.env` | High |

## Honest note

KeyShield finds **common, known-format leaks**. A clean result is **not** a
guarantee that your app is safe — always use server-side secrets, Row Level
Security, and least-privilege keys. If a real key leaked, **rotate it
first**; deleting the line does not remove it from git history or deployed
bundles.

## Run locally

```bash
npm install
npm run dev     # local development
npm test        # scanner unit tests
npm run build   # production build into docs/ (GitHub Pages)
```

Built with React + Vite. Scanner logic lives in `src/lib/scanner.js` as
pure, unit-tested functions.

## Author

Built by **Ritesh Kumar Mall** ([@Riteshmallcodes](https://github.com/Riteshmallcodes)).

More money tips in Hindi on Instagram:
[@money.mantra.hindi](https://www.instagram.com/money.mantra.hindi/)

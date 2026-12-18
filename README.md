# 🛡 FraudFerret

**Sniffs out crypto scams in your inbox before they get you.**

A local-first defense against crypto fraud that arrives by email. Built around four
attack priorities plus address-poisoning protection:

| Priority | Attack | Detection |
|----------|--------|-----------|
| #1 | **Phishing emails** | Phishing phrases, fake crypto-brand sender domains, lookalike links, IP/punycode links, link-text/destination mismatch |
| #3 | **Impersonation scams** | Brand display names on non-official domains, "support" identities on free mailboxes, Reply-To hijacking, executive/friend emergency phrasing |
| #5 | **Fake airdrops / giveaways** | "Send crypto, get more" patterns, claim/giveaway wording, wallet-connect requests |
| #7 | **Recovery / verification scams** | Any request for seed phrases, private keys, wallet "validation", KYC unlock emails |
| — | **Address poisoning** | Lookalike address pairs (same prefix/suffix, different middle), homoglyph swaps, zero-width characters, truncated addresses, near-matches of *your own* saved addresses |

Everything runs on your machine. The only optional network call is the push
notification for the phone flow.

---

## Architecture

```
Gmail (PC) ──Chrome extension──┐
                              ├──> Flask API (/scan) ──> detection engine ──> verdict
Gmail (phone) ──forward───────┘                               │
   to scan inbox ──IMAP watcher──────> ntfy.sh push ──────────┘
```

- **Detection engine** — pure-Python heuristics, no external services.
- **API + web UI** — paste an email and scan it from any device on your network.
- **Chrome extension** — scans the Gmail message you open on a PC.
- **Gmail watcher** — polls a dedicated scan inbox over IMAP and pushes the
  verdict to your phone via [ntfy.sh](https://ntfy.sh) (free, no account).

---

## Quick start (PC)

Requires Python 3.10+.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python run.py
```

Open <http://127.0.0.1:5000> — paste an email, or click one of the example
buttons, and press **Scan email**.

### CLI scan of a raw .eml file

```powershell
python scan_eml.py tests\samples\phishing.eml
```

### Run the tests

```powershell
python tests\test_detectors.py
```

---

## Chrome extension (PC / Gmail)

1. Keep the server running (`python run.py`).
2. Open `chrome://extensions` → enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Open Gmail in a tab. When you open a message:
   - suspicious emails get a colored banner above the message with the findings;
   - clean emails get a short green toast.
5. Click the extension icon to change the server URL or test the connection.

---

## Phone flow (Gmail app, iOS/Android)

Gmail's phone app cannot run browser extensions, so use the forward-to-scan flow:

1. Create a dedicated Gmail account for scanning, e.g. `mycryptoscan@gmail.com`.
2. Enable 2-Step Verification, then create an **App Password**
   (<https://myaccount.google.com/apppasswords>).
3. Pick a private topic name for push notifications, e.g. `ff-<random-string>`.
4. Install the **ntfy** app on your phone and subscribe to that topic.
5. Start the watcher with the environment variables set:

```powershell
$env:FF_SCAN_EMAIL="mycryptoscan@gmail.com"
$env:FF_SCAN_APP_PASSWORD="your-16-char-app-password"
$env:FF_NTFY_TOPIC="ff-<random-string>"
python run.py --mode watcher
```

6. When a suspicious email arrives on your phone, **forward it** to the scan
   address. Within ~30 seconds you get a push notification with the verdict and
   the top findings.

Optional watcher settings:

| Variable | Default | Meaning |
|----------|---------|---------|
| `FF_IMAP_HOST` | `imap.gmail.com` | IMAP server |
| `FF_POLL_SECONDS` | `30` | Poll interval |
| `FF_NTFY_TOPIC` | *(empty)* | Empty disables push; verdicts only print to console |

> Tip: ntfy topics are public unless you self-host with auth. Use a long random
> topic name and do not put sensitive email contents in notifications — the
> watcher only sends subject, sender, verdict and finding titles.

---

## Rules you should customize

All rule files live in `rules/` and are plain JSON:

| File | Purpose |
|------|---------|
| `watched_addresses.json` | **Add your own wallet addresses.** Any email containing a lookalike of these is flagged CRITICAL. This is the strongest address-poisoning defense. |
| `known_poisoned.json` | Known attacker addresses; matches are flagged CRITICAL. |
| `legit_domains.json` | Official crypto-brand domains used for lookalike detection. Add brands you use. |
| `keywords.json` | Extra keywords per category, matched as MEDIUM findings. |

Edit the files, then restart the server (or call `engine.rules.reload_rules()`).

### Example: protect your own address

```json
{
  "addresses": ["0xYourRealAddressHere000000000000000000000000"]
}
```

Now an email containing `0xYourRealAddressHere00000000000000000000000f`
(same first/last characters, different middle) is flagged CRITICAL.

---

## Verdict scale

| Verdict | Meaning | Typical action |
|---------|---------|----------------|
| `safe` | No indicators | Still apply common sense |
| `suspicious` | Weak signals | Verify through a second channel |
| `high_risk` | Strong fraud patterns | Do not click, do not reply |
| `critical` | Seed-phrase requests, poisoned addresses, send-to-receive scams | Do not interact at all |

Risk score 0–100 is a weighted sum: critical 40, high 25, medium 10, low 4.

---

## Project layout

```
engine/
  detector.py        orchestration + scoring
  addresses.py       address poisoning heuristics
  phishing.py        priority #1
  impersonation.py   priority #3
  airdrops.py        priority #5
  recovery.py        priority #7
  domains.py         URL/domain helpers
  eml.py             raw email parsing
  server.py          Flask API + web UI
  watcher.py         IMAP -> ntfy push (phone flow)
rules/               editable JSON rules
extension/           Chrome extension (PC Gmail)
tests/               detector tests + sample scam emails
run.py               entry point (server / watcher / both)
scan_eml.py          CLI scanner for .eml files
```

---

## Limitations (read this)

- These are **heuristics**, not a guarantee. A clean verdict does not prove an
  email is legitimate.
- The extension only scans messages you open in Gmail on desktop; Gmail's phone
  app needs the forward-to-scan flow.
- Address poisoning defense from a single email is inherently partial: without
  knowing the intended recipient, the engine compares addresses within the email
  and against `watched_addresses.json`. Keep your real addresses there.
- Rule-based detection can be evaded by rewording. Update `keywords.json` and
  brand lists as new campaigns appear.
- The ntfy push leaves your machine (topic, subject, sender, finding titles).
  Skip `FF_NTFY_TOPIC` if that is unacceptable.
- This tool is a defensive aid, not financial or legal advice. If funds were
  stolen, contact your exchange and local cybercrime authorities immediately.

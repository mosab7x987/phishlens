![phishlens](cover.webp)

# PhishLens

![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**الرابط يكذب. الرسالة تكذب. الدليل لا يكذب.**

PhishLens محلّل روابط ورسائل تصيّد (phishing) بالعربية والإنجليزية. تعطيه رابطاً أو رسالة مشبوهة، فيفكّكها إشارةً إشارة: انتحال علامة تجارية، حروف متشابهة (homograph)، نطاقات فرعية مضلّلة، حيلة `@`، روابط مختصرة تخفي الوجهة، ضغط الاستعجال، طلب كلمة المرور أو رمز التحقق — بالفصحى وباللهجة الشامية («ابعتلنا الكود اللي وصلك»). النتيجة درجة خطورة من 0 إلى 100 مع قائمة أدلة مسمّاة، كل دليل بنقاطه وسببه. لا شبكة، لا تتبّع، لا فتح للرابط أصلاً: التحليل محلي وحتمي بالكامل، بمكتبة بايثون القياسية فقط.

**The link lies. The message lies. The evidence doesn't.**

PhishLens is an Arabic/English phishing URL and message analyzer. Feed it a suspicious link or message and it takes it apart signal by signal — brand impersonation, homograph characters, deceptive subdomains, the `@` trick, destination-hiding shorteners, urgency pressure, password/OTP requests in English, Modern Standard Arabic, and Levantine dialect. Out comes a 0–100 risk score with a named evidence list: every signal, its points, and why it fired. Nothing is fetched, resolved, or looked up. The analysis is local, deterministic, and standard-library only.

## Quick start

```bash
git clone <this-repo>
cd phishlens
python3 -m phishlens url "http://paypal-secure-login.verify-account.xyz/login?cmd=confirm"
python3 -m phishlens text "عاجل: سيتم إغلاق حسابك خلال 24 ساعة، تحقق من حسابك فوراً وأدخل كلمة المرور من الرابط http://paypa1-verify.top/login"
python3 -m phishlens url "https://bit.ly/3xYzAbc" --json
```

Python 3.10+. Zero dependencies. Nothing to install to run it from the repo; `pip install .` also works and provides a `phishlens` command.

## Sample output (real, unedited)

```text
$ python3 -m phishlens url "http://paypal-secure-login.verify-account.xyz/login?cmd=confirm"
PHISHLENS - URL analysis
Target:  http://paypal-secure-login.verify-account.xyz/login?cmd=confirm
Score:   100/100  [####################]
Verdict: CRITICAL RISK / خطر حرج

Evidence:
  +40  Brand 'paypal' in subdomain of unrelated domain
       'paypal' appears in the subdomain, but the registrable domain is 'verify-account.xyz', which is not an official paypal domain. The subdomain is decoration; 'verify-account.xyz' is who you are actually talking to.
  +22  Credential / account-action keywords in URL
       Found: account, cmd, confirm, login, secure, verify. Phishing URLs advertise the action they want from you.
  +16  Brand impersonation + credential bait
       Imitating a brand and asking for account action in the same URL is the phishing pattern itself.
  +10  Plain http, not https
       Credentials sent here travel unencrypted, and no serious login page works this way anymore.
  +10  High-abuse TLD '.xyz'
       '.xyz' domains are cheap or free and heavily abused for phishing. Legitimate sites exist there too; this signal counts most in combination.
  +8   Brand impersonation on a high-abuse TLD
       A brand lookalike on a throwaway TLD is rarely an accident.
  +4   Long URL (63 characters)
       Long URLs hide the real domain on small screens.

Action: Treat as phishing. Do not open it, do not reply, do not enter anything.
```

```text
$ python3 -m phishlens text "عاجل: سيتم إغلاق حسابك خلال 24 ساعة، تحقق من حسابك فوراً وأدخل كلمة المرور من الرابط http://paypa1-verify.top/login"
PHISHLENS - TEXT analysis
Score:   100/100  [####################]
Verdict: CRITICAL RISK / خطر حرج

Evidence:
  +58  Embedded link scores 96/100 (CRITICAL RISK)
  +24  Asks for password / card secrets
  +16  Account closure / suspension threat
  +14  Link + credential/code request
  +14  Urgency / deadline pressure
  +14  Verify / update your identity or details
  +10  Account threat + credential request
  +8   Link + urgency
```

(Evidence detail lines and the per-link breakdown are trimmed in the second sample for length; the tool prints them in full.)

A shortener on its own is not called phishing — it is called unknown, because that is the truth:

```text
$ python3 -m phishlens url "https://bit.ly/3xYzAbc" --json
{
  "kind": "url",
  "target": "https://bit.ly/3xYzAbc",
  "score": 24,
  "verdict": "caution",
  "verdict_label": "CAUTION",
  "verdict_label_ar": "حذر",
  ...
}
```

And the real thing scores like the real thing: `https://accounts.google.com/signin` and `https://www.paypal.com/login` both score **0/100**, because the host is an official brand domain and credential keywords on it are not counted against it. A genuine Arabic OTP warning — «رمز التحقق الخاص بك هو 482913. لا تشاركه مع أحد» — scores **6/100**: the code is mentioned, nobody is asking you to hand it over, and the "do not share" warning suppresses the code-request patterns instead of being scored as the attack it warns against.

## What it checks

### URL heuristics

- **Brand impersonation** against a curated brand list (PayPal, Google, Microsoft, Apple, Amazon, WhatsApp, Telegram, Binance, banks, carriers, and more), with each brand's official domains whitelisted:
  - lookalikes flattened through a confusable skeleton — `paypa1`, `g00gle`, `rnicrosoft`, Cyrillic `pаypal` all collapse onto the brand they imitate;
  - typosquats by Levenshtein edit distance (1 edit strong, 2 edits weaker);
  - brand embedded in the domain (`paypal-secure-login.*`), parked in a subdomain of a stranger's domain (`paypal.com.evil.example`), or named in the path of an unrelated site;
  - brand-looking subdomains on free-hosting suffixes (`paypal.github.io`).
- **Homographs and punycode**: `xn--` hosts are decoded and judged on what they actually render as; mixed writing systems (Latin + Cyrillic/Greek/Arabic) and known lookalike characters are flagged by name.
- **Host tricks**: the `@` userinfo trick (including brand-dressed userinfo), raw IPv4/IPv6 hosts, decimal/hex/octal-encoded IPs (`http://2130706433/`), nonstandard ports, dangerous schemes (`javascript:`, `data:`), excessive subdomain levels, free-hosting subdomains.
- **Destination hiding**: known URL shorteners, open-redirect parameters, double percent-encoding, `//` in the path, URL length that pushes the real domain off a phone screen.
- **Domain shape**: high-abuse TLDs in two tiers (`.zip`/`.quest`/`.cfd` weigh more than `.online`/`.site`), Shannon entropy of the domain label, digit-heavy and hyphen-stuffed labels — all judged on the *decoded* label, so punycode's own hyphens don't count against a legitimate IDN (`münchen.de` scores 18, low).
- **Credential bait**: login/verify/secure/password/OTP/wallet-style keywords across host, path, and query; direct executable/APK/archive downloads.
- **Combinations**: brand impersonation + credential bait, hidden/raw host + credential bait, and brand lookalike + throwaway TLD each add their own evidence. Phishing is a pattern, not a single tell.

### Message heuristics (English + Arabic)

- **Pressure**: urgency and deadlines, account closure/suspension threats, secrecy demands, exclamation spam.
- **Harvest asks**: passwords, PINs, CVV, seed phrases, and — separately weighted — requests to send/share/forward a verification code.
- **Lures**: prizes, guaranteed-profit schemes, parcel/delivery fees, pay-to-release payments, "dear customer" impersonation greetings.
- **Arabic that matches how people actually write**: diacritics and tatweel stripped, إ/أ/آ folded to ا, ة to ه, ى to ي, Arabic-Indic digits (٢٤) read as numbers, Levantine dialect forms included («ابعتلنا الكود», «حسابك رح يتسكر»). Sloppy spelling does not slip past.
- **Embedded links** are extracted (including bare domains like `bit.ly/xyz`), each analyzed with the full URL engine, and the worst one folded into the message score with its own breakdown attached.
- **Negation guard**: a message that warns «لا تشارك الرمز» / "do not share this code" is not scored as asking for the code.

### Scoring, verdicts, exit codes

The score is the sum of evidence points, capped at 100. It is a triage ranking, **not a probability** — 70 does not mean "70% likely phishing", it means the evidence stack reached the high band.

| Score | Verdict | الحكم | Exit code |
|------:|---------|-------|----------:|
| 0–19 | LOW RISK | خطر منخفض | 0 |
| 20–39 | CAUTION | حذر | 1 |
| 40–69 | SUSPICIOUS | مشبوه | 2 |
| 70–89 | HIGH RISK | خطر عالٍ | 3 |
| 90–100 | CRITICAL RISK | خطر حرج | 4 |

Usage errors exit **64**, so a script can never confuse a typo with a risk verdict. `--json` emits the full report — score, verdict in both languages, every evidence item with code/points/title/detail/category, notes, parsed-URL details, and per-link breakdowns for messages.

### Library use

```python
from phishlens import analyze_url, analyze_text

report = analyze_url("https://paypa1.com/login")
report.score          # 70
report.verdict        # "high"
report.exit_code      # 3
[e.code for e in report.sorted_evidence()]
# ['brand_impersonation', 'combo_brand_credential', 'credential_keywords']

report = analyze_text("ابعتلنا الكود اللي وصلك بسرعة قبل ما يتسكر حسابك")
report.score          # 38
report.to_dict()      # JSON-ready dict
```

## Honest limits

Read these before trusting a score. They are limits of the design, not fine print.

- **Heuristics, not ground truth.** PhishLens never fetches the URL, resolves DNS, checks WHOIS/domain age, follows redirects, or inspects page content. A clean-looking domain serving a pixel-perfect login clone will score low here. A low score means "no strong signals in the string itself" — it is never a safety guarantee, and the tool says so in its own output.
- **Shorteners are opaque.** A `bit.ly` link scores caution (24) because its destination cannot be judged from the link. PhishLens will not follow it for you; that would mean opening the thing you are trying to judge.
- **The brand list is finite and curated.** A brand that is not listed gets no typosquatting check. Conversely, ordinary-word brands can false-positive: `apple-pie-recipes.com` scores 26 (caution) for embedding "apple" — wrong, but visibly reasoned, and the evidence tells you exactly why so you can overrule it.
- **Legitimate IDNs and cheap TLDs pay a small tax.** Real punycode domains and real `.xyz`/`.online` sites collect points for the company they keep. The weights are set so those signals alone stay in the low/caution bands; they bite in combination.
- **Arabic coverage is strong, not total.** Modern Standard Arabic and Levantine dialect are covered; other dialects, Arabizi (Arabic in Latin letters), and heavy slang are only partially matched. Novel lure wording in any language can evade phrase matching — the URL engine still judges the link.
- **Weights are judgment, tuned on examples, not trained on a labeled corpus.** There is no measured precision/recall claim here because there is no benchmark dataset behind one. The 73 unit tests pin the intended behavior on representative cases, legitimate ones included; they do not prove field accuracy.
- **Sender identity is out of scope.** PhishLens judges the message and link text you give it. It cannot verify who sent an SMS, whether a sender ID was spoofed, or whether an email passed SPF/DKIM/DMARC.

## Tests

```bash
python3 -m unittest discover -s tests -v
# Ran 73 tests in 0.08s — OK
```

73 tests, no network, deterministic: legitimate official domains and genuine OTP warnings must stay low; homographs, typosquats, `@` tricks, encoded IPs, Arabic and dialect lures must score high; CLI exit codes and JSON shape are pinned.

## Layout

```text
phishlens/
  __init__.py       public API: analyze_url, analyze_text, extract_urls
  __main__.py       python -m phishlens
  cli.py            argument parsing, human + JSON rendering, exit codes
  models.py         Evidence, Report, verdict bands
  brands.py         brand/official-domain list, TLD tiers, shorteners
  normalize.py      confusable skeleton, Arabic folding, distance, entropy
  url_analyzer.py   the URL heuristic engine
  text_analyzer.py  the message heuristic engine (EN + AR)
tests/              73 unittest tests
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Mosab Ammar Al Ahmed.

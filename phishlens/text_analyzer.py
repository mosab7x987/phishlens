"""Message-text heuristics for English and Arabic phishing lures.

Phrase lists are written in the folded form produced by
``normalize_message`` (ة -> ه, إ/أ -> ا, ى -> ي, diacritics stripped),
so spelling variants and missing hamzas do not defeat matching.
Levantine dialect forms (ابعتلنا الكود, حسابك رح يتسكر) are included
alongside Modern Standard Arabic because that is how victims are
actually addressed.
"""

from __future__ import annotations

import re

from .models import Evidence, Report
from .normalize import normalize_message
from .url_analyzer import analyze_url

# (code, points, title, detail, [regex patterns on normalized text])
_SIGNALS: tuple[tuple[str, int, str, str, tuple[str, ...]], ...] = (
    (
        "urgency", 14, "Urgency / deadline pressure",
        "Phishing manufactures a deadline so the victim acts before thinking.",
        (
            r"\burgent(ly)?\b", r"\bact now\b", r"\bimmediately\b",
            r"\bwithin (24|48|12) hours?\b", r"\bexpires? (today|tonight|soon)\b",
            r"\bfinal (warning|notice)\b", r"\blast chance\b",
            r"عاجل", r"فورا", r"خلال (24|48|12) ساعه", r"تنبيه اخير",
            r"اخر فرصه", r"قبل فوات الاوان", r"ينتهي اليوم", r"بسرعه قبل",
            r"اليوم فقط", r"مده محدوده",
        ),
    ),
    (
        "account_threat", 16, "Account closure / suspension threat",
        "Threatening the account is the lever that makes people click.",
        (
            r"\baccount (has been |will be )?(suspended|locked|closed|disabled|frozen|restricted)\b",
            r"\b(suspend|close|disable|freeze|lock)(ing)? your account\b",
            r"\bunusual activity\b", r"\bsuspicious (activity|login|attempt)\b",
            r"سيتم (اغلاق|تعليق|حظر|ايقاف|تجميد) حسابك",
            r"(اغلاق|تعليق|حظر|ايقاف|تجميد) حسابك",
            r"حسابك (سيتم|سوف|رح|راح) (يتسكر|يتوقف|يغلق|ينحظر|يتجمد)",
            r"حسابك مهدد", r"نشاط مشبوه", r"محاوله دخول مشبوهه",
            r"تم ايقاف حسابك", r"تم تعليق حسابك",
        ),
    ),
    (
        "credential_request", 24, "Asks for password / card secrets",
        "No legitimate service needs your password, PIN, CVV, or seed "
        "phrase sent to it. Asking is the attack.",
        (
            r"\b(enter|send|share|provide|confirm) your (password|pin|cvv|card (number|details)|seed phrase|private key)\b",
            r"\byour (password|pin|cvv) (is required|to continue)\b",
            r"(ادخل|ارسل|شارك|اكتب) كلمه (المرور|السر)",
            r"(ادخل|ارسل|شارك) الرقم السري",
            r"(ادخل|ارسل|شارك) (بيانات|رقم) بطاقتك",
            r"رقم البطاقه وتاريخ الانتهاء",
            r"(عباره|كلمات) الاسترداد", r"المفتاح الخاص",
            r"ابعت(لنا)? كلمه السر",
        ),
    ),
    (
        "otp_request", 24, "Asks you to hand over a verification code",
        "A one-time code proves it is you. Whoever asks you to send or "
        "share it is trying to become you.",
        (
            r"\b(send|share|forward|give|tell) (us |me )?(the )?(otp|verification code|code|pin)\b",
            r"\benter the (otp|verification code) (here|below|to)\b",
            r"(ارسل|شارك|ابعث) (لنا )?(رمز التحقق|الكود|الرمز)",
            r"ابعت(لنا)? (الكود|الرمز)",
            r"الكود اللي وصلك", r"الرمز الذي وصلك",
            r"ادخل رمز التحقق (هنا|في الرابط|للمتابعه)",
        ),
    ),
    (
        "verify_identity", 14, "Verify / update your identity or details",
        "'Verify your account' is the standard costume for a credential "
        "harvest page.",
        (
            r"\bverify your (account|identity|details|information)\b",
            r"\bconfirm your (identity|details|account|information)\b",
            r"\bupdate your (account|details|information|payment)\b",
            r"تحقق من حسابك", r"تاكيد (هويتك|حسابك|بياناتك)",
            r"تحديث بياناتك", r"اكد بياناتك", r"وثق حسابك",
            r"بدنا نتاكد من حسابك", r"لازم تاكد حسابك",
        ),
    ),
    (
        "click_pressure", 10, "Pushes you to click / open a link",
        "The link is the payload; the text exists to get it opened.",
        (
            r"\bclick (here|the link|below)\b", r"\btap (here|the link)\b",
            r"\bopen the link\b", r"\bfollow the link\b",
            r"اضغط هنا", r"انقر (هنا|على الرابط)", r"ادخل (من|على) الرابط",
            r"افتح الرابط", r"من خلال الرابط التالي", r"عبر الرابط",
        ),
    ),
    (
        "prize_lure", 16, "Prize / lottery lure",
        "You did not win a prize you never entered for.",
        (
            r"\byou (have )?won\b", r"\bclaim your (prize|reward|gift)\b",
            r"\blottery\b", r"\bprize (winner|waiting)\b",
            r"مبروك.*(ربحت|فزت)", r"لقد (ربحت|فزت)", r"استلم جائزتك",
            r"جائزه نقديه", r"ربحت جائزه", r"فزت بجائزه",
        ),
    ),
    (
        "money_lure", 12, "Easy-money / guaranteed-return lure",
        "Guaranteed profit offered by message is a scam with extra steps.",
        (
            r"\bguaranteed (profit|return|income)\b", r"\bdouble your money\b",
            r"\bearn \$?\d+ (per|a) day\b", r"\bfree money\b",
            r"استثمار مضمون", r"اربح المال", r"دخل يومي مضمون",
            r"ضاعف اموالك", r"ربح مضمون",
        ),
    ),
    (
        "payment_request", 16, "Asks for a payment / fee / transfer",
        "A fee to 'release' money, a parcel, or an account is advance-fee "
        "fraud in modern dress.",
        (
            r"\bpay (a |the )?(fee|charge) to (release|unlock|receive)\b",
            r"\btransfer (the )?(money|amount|funds) (now|immediately|to)\b",
            r"ادفع رسوم", r"حول المبلغ", r"ادفع (الان|فورا) لاستلام",
            r"رسوم (الاستلام|التفعيل|فك الحظر)",
        ),
    ),
    (
        "impersonation_greeting", 8, "Generic 'dear customer' impersonation greeting",
        "Real services usually address you by name; bulk phishing cannot.",
        (
            r"\bdear (customer|user|client|member)\b",
            r"\bvalued customer\b",
            r"عزيزي العميل", r"عميلنا العزيز", r"عزيزي المشترك",
            r"من فريق (الدعم|الامان)", r"قسم الامان",
        ),
    ),
    (
        "secrecy_pressure", 10, "Secrecy pressure",
        "'Do not tell anyone' isolates the victim from the one person who "
        "would spot the scam.",
        (
            r"\bdo ?n[o']t tell anyone\b", r"\bkeep (this|it) secret\b",
            r"لا تخبر احدا", r"لا تخبر حدا", r"خلي الموضوع سري",
        ),
    ),
    (
        "delivery_lure", 10, "Parcel / delivery lure",
        "Fake delivery notices are among the most-sent phishing lures.",
        (
            r"\byour (parcel|package|shipment) (is|has been) (held|delayed|waiting)\b",
            r"\bdelivery (failed|attempt|fee)\b",
            r"طردك (محتجز|بانتظارك|متاخر)", r"شحنتك (محتجزه|بانتظارك)",
            r"حواله بانتظارك", r"حوالتك جاهزه",
        ),
    ),
)

# A genuine bank OTP message says the opposite of a phishing one:
# "do not share this code". When that warning is present, share/send
# code patterns are suppressed so the real warning is not scored as
# the attack it warns against.
_NEGATION_GUARDS = (
    "لا تشارك", "لا تشاركه", "لن نطلب", "لا ترسل الرمز", "لا تعطي الرمز",
    "do not share", "don't share", "never share", "we will never ask",
    "will never ask",
)

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>()\[\]{}\"'،؛]+"
    r"|(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:com|net|org|io|xyz|top|click|info|"
    r"online|site|live|me|ly|cc|gd|gy|at|to|ru|su|zip|mov|quest|cfd|sbs|"
    r"rest|bond|icu|buzz|loan|work|cam|fun|club|vip|win|support|gq|tk|"
    r"ml|cf|ga|sy|sa|ae|eg|tr)(?:/[^\s<>()\[\]{}\"'،؛]*)?",
    re.IGNORECASE,
)


def extract_urls(text: str) -> list[str]:
    """URLs and bare domains mentioned in a message, in order, deduplicated."""
    found: list[str] = []
    for match in _URL_RE.finditer(text or ""):
        candidate = match.group(0).rstrip(".,;:!?؟،؛)")
        if candidate and candidate not in found:
            found.append(candidate)
    return found


def analyze_text(message: str) -> Report:
    """Score one message. Embedded URLs are analyzed and folded in."""
    raw = message or ""
    report = Report(kind="text", target=raw)
    add = report.evidence.append
    normalized = normalize_message(raw)

    if not normalized:
        add(Evidence("empty_text", 0, "Empty message",
                     "Nothing to analyze.", "structure"))
        return report

    guarded = any(guard in normalized for guard in _NEGATION_GUARDS)
    if guarded:
        report.notes.append(
            "Message contains a 'do not share your code' style warning; "
            "code-sharing patterns were suppressed for it.")

    fired: set[str] = set()
    for code, points, title, detail, patterns in _SIGNALS:
        if guarded and code in ("otp_request", "credential_request"):
            # Still catch direct password asks; only the share/send-code
            # reading is neutralized by the warning.
            if code == "otp_request":
                continue
        for pattern in patterns:
            match = re.search(pattern, normalized)
            if match:
                add(Evidence(code, points, title,
                             f"{detail} Matched: '{match.group(0)}'.", "message"))
                fired.add(code)
                break

    # A bare OTP mention (a real code arriving) is weak evidence alone.
    if "otp_request" not in fired and re.search(
        r"\b(otp|verification code)\b|رمز التحقق|كود التحقق", normalized
    ):
        add(Evidence("otp_mention", 6, "Mentions a verification code",
                     "A code is mentioned but nobody is asking you to hand "
                     "it over. Weak signal on its own.", "message"))
        fired.add("otp_mention")

    exclamations = raw.count("!") + raw.count("¡")
    if exclamations >= 4:
        add(Evidence("exclamation_spam", 4, "Exclamation spam",
                     f"{exclamations} exclamation marks. Manufactured "
                     "excitement is a bulk-scam habit.", "message"))

    # --- embedded URLs ----------------------------------------------------
    url_reports = [analyze_url(url) for url in extract_urls(raw)]
    report.urls = url_reports
    report.details = {
        "urls_found": [url.target for url in url_reports],
        "arabic_text": bool(re.search(r"[\u0600-\u06FF]", raw)),
    }
    worst = max(url_reports, key=lambda item: item.score, default=None)
    if worst is not None and worst.score > 0:
        contribution = round(worst.score * 0.6)
        add(Evidence(
            "embedded_url_risk", contribution,
            f"Embedded link scores {worst.score}/100 ({worst.verdict_label})",
            f"Worst link: {worst.target}. Its own evidence is in the "
            "per-URL breakdown.", "url"))
        fired.add("embedded_url")

    # --- combinations -------------------------------------------------------
    has_link = bool(url_reports)
    if has_link and ("credential_request" in fired or "otp_request" in fired
                     or "verify_identity" in fired):
        add(Evidence("combo_link_credential", 14,
                     "Link + credential/code request",
                     "A message that both sends you somewhere and wants "
                     "your secrets is phishing until proven otherwise.",
                     "combo"))
    if has_link and "urgency" in fired:
        add(Evidence("combo_link_urgency", 8, "Link + urgency",
                     "Deadline pressure attached to a link is engineered "
                     "to stop you checking the destination.", "combo"))
    if "account_threat" in fired and (
        "credential_request" in fired or "otp_request" in fired
        or "verify_identity" in fired
    ):
        add(Evidence("combo_threat_credential", 10,
                     "Account threat + credential request",
                     "Threaten the account, then harvest the login: the "
                     "oldest script in the book, still running.", "combo"))
    if "prize_lure" in fired and "payment_request" in fired:
        add(Evidence("combo_prize_fee", 10, "Prize + fee to claim it",
                     "Paying to receive a prize means the prize is you.",
                     "combo"))

    return report

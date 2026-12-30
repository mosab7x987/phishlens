"""Reference data: brands worth impersonating, risky TLDs, shorteners.

This is a curated, finite list. A brand that is not listed here gets no
typosquatting check, and a listed brand can still appear in legitimate
domains (``apple-pie-recipes.example``). Both limits are stated in the
README; the analyzer never claims otherwise.
"""

from __future__ import annotations

# brand token -> official registrable domains (host equal to, or a
# subdomain of, one of these is treated as the real brand).
BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.me"}),
    "google": frozenset({"google.com"}),
    "gmail": frozenset({"gmail.com", "google.com"}),
    "youtube": frozenset({"youtube.com", "youtu.be"}),
    "microsoft": frozenset(
        {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"}
    ),
    "outlook": frozenset({"outlook.com", "live.com", "microsoft.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "icloud": frozenset({"icloud.com", "apple.com"}),
    "amazon": frozenset(
        {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.sa", "amazon.ae", "amazon.eg"}
    ),
    "facebook": frozenset({"facebook.com", "fb.com", "meta.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp": frozenset({"whatsapp.com", "whatsapp.net", "wa.me"}),
    "telegram": frozenset({"telegram.org", "t.me"}),
    "netflix": frozenset({"netflix.com"}),
    "binance": frozenset({"binance.com"}),
    "coinbase": frozenset({"coinbase.com"}),
    "metamask": frozenset({"metamask.io"}),
    "chase": frozenset({"chase.com", "jpmorganchase.com"}),
    "hsbc": frozenset({"hsbc.com", "hsbc.co.uk"}),
    "barclays": frozenset({"barclays.co.uk", "barclays.com"}),
    "dhl": frozenset({"dhl.com"}),
    "fedex": frozenset({"fedex.com"}),
    "steam": frozenset({"steampowered.com", "steamcommunity.com"}),
    "discord": frozenset({"discord.com", "discord.gg"}),
    "linkedin": frozenset({"linkedin.com"}),
    "snapchat": frozenset({"snapchat.com"}),
    "tiktok": frozenset({"tiktok.com"}),
    "yahoo": frozenset({"yahoo.com"}),
    "spotify": frozenset({"spotify.com"}),
    "adobe": frozenset({"adobe.com"}),
    "dropbox": frozenset({"dropbox.com"}),
    "github": frozenset({"github.com"}),
    "gitlab": frozenset({"gitlab.com"}),
    "roblox": frozenset({"roblox.com"}),
    "syriatel": frozenset({"syriatel.sy"}),
    "mtn": frozenset({"mtn.com", "mtn.com.sy"}),
}

# Brands that are also ordinary words. An embedded match (apple-pie) is
# weaker evidence for these than for a coined name like "paypal".
GENERIC_WORD_BRANDS = frozenset({"apple", "amazon", "chase", "steam", "discord", "mtn"})

# TLD -> points. Cheap / abused TLDs that show up disproportionately in
# phishing kits. Plenty of legitimate sites use .xyz or .online, so the
# medium tier is deliberately small.
SUSPICIOUS_TLDS: dict[str, int] = {
    # high-abuse tier
    "zip": 16, "mov": 16, "gq": 16, "tk": 16, "ml": 16, "cf": 16,
    "ga": 16, "quest": 16, "cfd": 16, "sbs": 16, "rest": 16, "bond": 16,
    "icu": 16, "top": 14, "click": 14, "loan": 14, "buzz": 14,
    # medium tier
    "xyz": 10, "work": 10, "cam": 10, "fun": 10, "online": 8,
    "site": 8, "live": 8, "club": 8, "vip": 10, "win": 10,
    "support": 10, "info": 6,
}

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
    "shorturl.at", "is.gd", "v.gd", "ow.ly", "buff.ly", "rebrand.ly",
    "s.id", "shorte.st", "adf.ly", "bc.vc", "yourls.org", "trib.al",
    "bl.ink", "short.io", "tiny.cc", "qr.ae", "vurl.com", "x.co",
    "soo.gd", "clck.ru", "u.to", "j.mp", "q.gs", "po.st", "migre.me",
})

# Anyone can register a subdomain here in minutes; a brand-looking
# subdomain on one of these proves nothing about who runs it.
FREE_HOSTING_SUFFIXES = (
    "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "firebaseapp.com", "web.app", "blogspot.com",
    "wordpress.com", "weebly.com", "wixsite.com", "ngrok.io",
    "trycloudflare.com", "repl.co", "glitch.me", "surge.sh",
    "000webhostapp.com", "infinityfreeapp.com", "rf.gd",
)

# Credential / account-action words in a host, path, or query.
CREDENTIAL_KEYWORDS = frozenset({
    "login", "log-in", "signin", "sign-in", "signon", "verify",
    "verification", "secure", "security", "account", "password",
    "passwd", "credential", "credentials", "otp", "pin", "cvv",
    "confirm", "confirmation", "update", "recover", "recovery",
    "wallet", "seed", "auth", "authenticate", "validate", "unlock",
    "suspended", "billing", "payment", "checkout", "banking",
    "webscr", "cmd", "session", "token", "reset-password",
})

# Two-label public suffixes where the registrable domain is three labels.
SECOND_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "com.sa", "com.sy", "com.eg", "com.ae",
    "com.tr", "com.br", "com.au", "co.jp", "co.kr", "com.cn", "com.tw",
    "co.in", "com.mx", "com.ar", "co.za", "com.pl", "com.ng", "com.pk",
    "com.bd", "com.vn", "com.ph", "com.my", "com.sg", "co.id", "co.th",
})

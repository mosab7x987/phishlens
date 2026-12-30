"""URL heuristics. The URL is parsed and judged; it is never fetched."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit

from .brands import (
    BRANDS,
    CREDENTIAL_KEYWORDS,
    FREE_HOSTING_SUFFIXES,
    GENERIC_WORD_BRANDS,
    SECOND_LEVEL_SUFFIXES,
    SHORTENERS,
    SUSPICIOUS_TLDS,
)
from .models import Evidence, Report
from .normalize import confusable_chars, levenshtein, scripts_in, shannon_entropy, skeleton

_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
_EXECUTABLE_EXTS = (".exe", ".apk", ".scr", ".bat", ".cmd", ".msi", ".dmg", ".jar", ".ps1")
_ARCHIVE_EXTS = (".zip", ".rar", ".7z", ".iso")
_REDIRECT_PARAMS = ("url=", "redirect=", "redirect_uri=", "next=", "return=", "goto=", "dest=")


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (eTLD+1) without a public-suffix list."""
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in SECOND_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> str | None:
    """Return 'ipv4'/'ipv6'/'encoded' if the host is an IP literal."""
    try:
        return "ipv6" if ipaddress.ip_address(host).version == 6 else "ipv4"
    except ValueError:
        pass
    # Decimal / hex integer forms browsers happily resolve: 2130706433,
    # 0x7f000001. Legitimate links essentially never look like this.
    if re.fullmatch(r"\d{8,10}", host) or re.fullmatch(r"0x[0-9a-fA-F]{6,8}", host):
        return "encoded"
    if re.fullmatch(r"0[0-7]+(\.0[0-7]+){3}", host):  # octal dotted quad
        return "encoded"
    return None


def _decode_punycode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _brand_check(host: str, registrable: str, path_query: str) -> Evidence | None:
    """Strongest brand-impersonation signal, or None for the real brand."""
    labels = [label for label in host.split(".") if label]
    if not labels:
        return None
    reg_labels = registrable.split(".")
    sld = reg_labels[0] if reg_labels else ""
    subdomains = labels[: len(labels) - len(reg_labels)] if len(labels) > len(reg_labels) else []
    decoded_host = _decode_punycode(host)
    decoded_sld = registrable_domain(decoded_host).split(".")[0]
    sld_skeleton = skeleton(decoded_sld)
    subdomain_text = ".".join(subdomains)
    subdomain_skeleton = skeleton(_decode_punycode(subdomain_text)) if subdomains else ""

    best: Evidence | None = None

    def consider(points: int, title: str, detail: str) -> None:
        nonlocal best
        if best is None or points > best.points:
            best = Evidence("brand_impersonation", points, title, detail, "brand")

    for brand, officials in BRANDS.items():
        if host in officials or any(host.endswith("." + official) for official in officials):
            continue  # this really is the brand; no impersonation here
        brand_skeleton = skeleton(brand)

        # Brand parked in a subdomain of somebody else's domain:
        # paypal.com.evil.example, paypal.evil.example
        if subdomain_skeleton and (
            brand_skeleton in subdomain_skeleton
            or brand in subdomain_text.replace("-", "")
        ):
            consider(
                40,
                f"Brand '{brand}' in subdomain of unrelated domain",
                f"'{brand}' appears in the subdomain, but the registrable "
                f"domain is '{registrable}', which is not an official "
                f"{brand} domain. The subdomain is decoration; "
                f"'{registrable}' is who you are actually talking to.",
            )
            continue

        if registrable in FREE_HOSTING_SUFFIXES:
            # github.io itself is not impersonating GitHub; only a
            # brand-looking subdomain on it (checked above) counts.
            continue

        if sld_skeleton == brand_skeleton:
            # paypal.xyz, paypa1.com, pаypal.com (Cyrillic а)
            if decoded_sld.lower() == brand:
                consider(
                    40,
                    f"Brand name '{brand}' on a non-official domain",
                    f"The domain is '{registrable}', not an official "
                    f"{brand} domain ({', '.join(sorted(officials))}).",
                )
            else:
                consider(
                    44,
                    f"Lookalike of '{brand}' (homograph / character swap)",
                    f"'{decoded_sld}' visually imitates '{brand}' once "
                    f"confusable characters are flattened, but "
                    f"'{registrable}' is not an official {brand} domain.",
                )
            continue

        if brand_skeleton in sld_skeleton and len(brand) >= 4:
            # paypal-secure-login.com, securepaypal-verify.com
            points = 20 if brand in GENERIC_WORD_BRANDS else 34
            consider(
                points,
                f"Brand '{brand}' embedded in domain name",
                f"'{registrable}' embeds '{brand}' but is not an official "
                f"{brand} domain ({', '.join(sorted(officials))}).",
            )
            continue

        distance = levenshtein(sld_skeleton, brand_skeleton)
        if distance == 1 and len(brand) >= 4:
            consider(
                34,
                f"Typosquat of '{brand}' (edit distance 1)",
                f"'{decoded_sld}' is one edit away from '{brand}' and "
                f"'{registrable}' is not an official {brand} domain.",
            )
        elif distance == 2 and len(brand) >= 6:
            consider(
                20,
                f"Near-typosquat of '{brand}' (edit distance 2)",
                f"'{decoded_sld}' is two edits away from '{brand}' and "
                f"'{registrable}' is not an official {brand} domain.",
            )

    if best is None and path_query:
        # Brand only in the path of an unrelated site: weaker, still noted.
        path_skeleton = skeleton(unquote(path_query).lower())
        for brand, officials in BRANDS.items():
            if host in officials or any(host.endswith("." + o) for o in officials):
                continue
            if len(brand) >= 5 and skeleton(brand) in path_skeleton:
                consider(
                    14,
                    f"Brand '{brand}' named in path of unrelated domain",
                    f"'{brand}' appears in the path/query, but the host is "
                    f"'{host}', not an official {brand} domain.",
                )
                break
    return best


def _official_brand(host: str) -> str | None:
    for brand, officials in BRANDS.items():
        if host in officials or any(host.endswith("." + o) for o in officials):
            return brand
    return None


def analyze_url(raw_url: str) -> Report:
    """Score one URL string. Never touches the network."""
    raw = (raw_url or "").strip()
    report = Report(kind="url", target=raw)
    add = report.evidence.append

    if not raw:
        add(Evidence("empty_url", 30, "Empty URL", "Nothing to analyze.", "structure"))
        return report

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", raw)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme in _DANGEROUS_SCHEMES:
        add(Evidence(
            "dangerous_scheme", 80, f"Dangerous scheme '{scheme}:'",
            "This is not a web address; it is code or embedded content "
            "dressed as a link.", "structure"))
        report.details = {"scheme": scheme, "host": ""}
        return report

    parse_target = raw
    if not scheme:
        parse_target = "https://" + raw
        report.notes.append("No scheme given; parsed as https:// for analysis.")
    elif scheme not in ("http", "https"):
        add(Evidence(
            "unusual_scheme", 25, f"Unusual scheme '{scheme}:'",
            "Ordinary web links use https. Anything else deserves scrutiny "
            "before it is opened.", "structure"))

    try:
        parts = urlsplit(parse_target)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        add(Evidence("unparseable_url", 35, "URL could not be parsed",
                     "A malformed URL is itself a red flag.", "structure"))
        return report

    if not host:
        add(Evidence("no_host", 35, "URL has no host",
                     "There is no identifiable destination domain.", "structure"))
        return report

    registrable = registrable_domain(host)
    labels = [label for label in host.split(".") if label]
    reg_labels = registrable.split(".")
    sld = reg_labels[0] if reg_labels else ""
    subdomains = labels[: len(labels) - len(reg_labels)] if len(labels) > len(reg_labels) else []
    tld = labels[-1] if labels else ""
    path_query = (parts.path or "") + ("?" + parts.query if parts.query else "")
    decoded_host = _decode_punycode(host)
    official = _official_brand(host)

    report.details = {
        "scheme": scheme or "https (assumed)",
        "host": host,
        "registrable_domain": registrable,
        "decoded_host": decoded_host,
        "official_brand_domain": official,
    }
    if official:
        report.notes.append(
            f"Host is an official {official} domain; brand and credential-"
            "keyword checks are suppressed for it.")

    # --- transport / structure -------------------------------------------
    if scheme == "http":
        add(Evidence("plain_http", 10, "Plain http, not https",
                     "Credentials sent here travel unencrypted, and no "
                     "serious login page works this way anymore.", "structure"))
    if parts.username or parts.password:
        userinfo = unquote(parts.username or "")
        points = 34
        detail = (
            f"Everything before '@' is userinfo, not the destination. The "
            f"real host is '{host}'.")
        if any(brand in userinfo.lower() for brand in BRANDS) or "." in userinfo:
            points += 16
            detail += (f" The userinfo ('{userinfo}') is dressed up to look "
                       "like the real site.")
        add(Evidence("at_trick", points, "'@' userinfo trick", detail, "structure"))
    if port and port not in (80, 443):
        add(Evidence("nonstandard_port", 12, f"Nonstandard port {port}",
                     "Login pages on odd ports are a phishing-kit habit.",
                     "structure"))
    if len(raw) > 90:
        add(Evidence("long_url", 8, f"Very long URL ({len(raw)} characters)",
                     "Length is used to push the real domain out of sight "
                     "on a phone screen.", "structure"))
    elif len(raw) > 60:
        add(Evidence("long_url", 4, f"Long URL ({len(raw)} characters)",
                     "Long URLs hide the real domain on small screens.",
                     "structure"))

    # --- host identity ----------------------------------------------------
    ip_kind = _is_ip(host)
    if ip_kind:
        points = 38 if ip_kind == "encoded" else 30
        add(Evidence(
            "ip_host", points,
            "Encoded IP address as host" if ip_kind == "encoded" else "IP address as host",
            f"The host is '{host}', a raw {ip_kind} address. Real services "
            "use names; throwaway phishing hosts use numbers.", "host"))
    if any(label.startswith("xn--") for label in labels):
        add(Evidence(
            "punycode", 18, "Punycode (xn--) host",
            f"'{host}' decodes to '{decoded_host}'. Punycode is legitimate "
            "for real internationalized domains and is also the standard "
            "vehicle for homograph impersonation.", "host"))
    if any(ord(char) > 127 for char in host):
        add(Evidence(
            "unicode_host", 8, "Raw Unicode in host",
            f"The host '{host}' contains non-ASCII characters.", "host"))
    scripts = scripts_in(decoded_host)
    if len(scripts) > 1:
        add(Evidence(
            "mixed_scripts", 22, "Mixed writing systems in host",
            f"'{decoded_host}' mixes {', '.join(sorted(scripts))} letters. "
            "That is how a Cyrillic 'а' hides inside a Latin brand name.",
            "host"))
    confusables = confusable_chars(decoded_host)
    if confusables:
        add(Evidence(
            "homograph_chars", 20, "Homograph characters in host",
            "Characters " + ", ".join(repr(c) for c in confusables) +
            " imitate Latin letters but are not Latin.", "host"))
    if registrable in SHORTENERS or host in SHORTENERS:
        add(Evidence(
            "url_shortener", 24, "URL shortener hides the destination",
            f"'{registrable}' redirects elsewhere; the real destination "
            "cannot be judged from this link alone.", "host"))
    if tld in SUSPICIOUS_TLDS and not ip_kind:
        add(Evidence(
            "suspicious_tld", SUSPICIOUS_TLDS[tld], f"High-abuse TLD '.{tld}'",
            f"'.{tld}' domains are cheap or free and heavily abused for "
            "phishing. Legitimate sites exist there too; this signal "
            "counts most in combination.", "host"))
    real_subdomains = ([] if ip_kind else
                       [label for label in subdomains if label != "www"])
    if len(real_subdomains) >= 4:
        add(Evidence("excessive_subdomains", 18,
                     f"{len(real_subdomains)} subdomain levels",
                     f"'{host}' buries the registrable domain "
                     f"'{registrable}' under subdomain noise.", "host"))
    elif len(real_subdomains) == 3:
        add(Evidence("excessive_subdomains", 12,
                     "3 subdomain levels",
                     f"'{host}' buries the registrable domain "
                     f"'{registrable}' under subdomain noise.", "host"))
    elif len(real_subdomains) == 2:
        add(Evidence("excessive_subdomains", 5,
                     "2 subdomain levels",
                     f"Subdomains: {'.'.join(real_subdomains)}; registrable "
                     f"domain is '{registrable}'.", "host"))
    for suffix in FREE_HOSTING_SUFFIXES:
        if host.endswith("." + suffix):
            add(Evidence(
                "free_hosting", 8, f"Free-hosting subdomain (*.{suffix})",
                "Anyone can register a subdomain here in minutes, so the "
                "name proves nothing about who runs the page.", "host"))
            break

    # --- domain shape -----------------------------------------------------
    # Shape is judged on the decoded label: the hyphens and digits of
    # xn-- encoding are not the registrant's doing.
    shape_sld = registrable_domain(decoded_host).split(".")[0]
    if not ip_kind:
        entropy = shannon_entropy(shape_sld)
        if len(shape_sld) >= 12 and entropy >= 3.8:
            add(Evidence(
                "high_entropy_domain", 10,
                f"Random-looking domain label (entropy {entropy:.2f})",
                f"'{shape_sld}' looks machine-generated, a hallmark of "
                "disposable phishing domains.", "host"))
        if len(shape_sld) >= 22:
            add(Evidence("long_domain_label", 6,
                         f"Long domain label ({len(shape_sld)} characters)",
                         f"'{shape_sld}' is unusually long for a real brand domain.",
                         "host"))
        digits = sum(char.isdigit() for char in shape_sld)
        if len(shape_sld) >= 6 and digits / len(shape_sld) > 0.35:
            add(Evidence("digit_heavy_domain", 8,
                         "Digit-heavy domain label",
                         f"'{shape_sld}' is {digits}/{len(shape_sld)} digits.", "host"))
        hyphens = shape_sld.count("-")
        if hyphens >= 3:
            add(Evidence("many_hyphens", 10, f"{hyphens} hyphens in domain",
                         "Hyphen-stuffed domains imitate brand-plus-action "
                         "phrasing (brand-secure-login-verify).", "host"))
        elif hyphens == 2:
            add(Evidence("many_hyphens", 6, "2 hyphens in domain",
                         f"'{shape_sld}' stacks hyphenated words.", "host"))

    # --- brand impersonation ----------------------------------------------
    brand_evidence = None if official else _brand_check(host, registrable, path_query)
    if brand_evidence:
        add(brand_evidence)

    # --- credential bait in host / path / query ---------------------------
    keyword_hits: list[str] = []
    if not official:
        haystack = unquote(host + path_query).lower()
        tokens = set(re.split(r"[^a-z0-9-]+", haystack))
        compact = haystack.replace("-", "")
        keyword_hits = sorted(
            keyword for keyword in CREDENTIAL_KEYWORDS
            if keyword in tokens or (len(keyword) >= 5 and keyword in compact)
        )
        if keyword_hits:
            points = min(22, 10 + 4 * (len(keyword_hits) - 1))
            add(Evidence(
                "credential_keywords", points,
                "Credential / account-action keywords in URL",
                "Found: " + ", ".join(keyword_hits[:8]) +
                ". Phishing URLs advertise the action they want from you.",
                "content"))

    # --- path tricks --------------------------------------------------------
    lowered_path = unquote(parts.path or "").lower()
    if lowered_path.endswith(_EXECUTABLE_EXTS):
        add(Evidence("executable_download", 18, "Direct executable / APK download",
                     f"The path ends in a program file ({lowered_path.rsplit('.', 1)[-1]}). "
                     "A 'login' or 'update' that installs software is malware "
                     "delivery until proven otherwise.", "content"))
    elif lowered_path.endswith(_ARCHIVE_EXTS):
        add(Evidence("archive_download", 8, "Direct archive download",
                     "The link downloads an archive file directly.", "content"))
    query_lower = (parts.query or "").lower()
    if any(param in query_lower for param in _REDIRECT_PARAMS) and (
        "http" in query_lower or "%2f%2f" in query_lower
    ):
        add(Evidence("open_redirect_param", 10, "Redirect parameter to another site",
                     "The query carries a destination URL, a classic way to "
                     "bounce a victim from a trusted-looking link to a "
                     "phishing page.", "structure"))
    if "%25" in raw:
        add(Evidence("double_encoding", 10, "Double percent-encoding (%25)",
                     "Double encoding is used to slip characters past "
                     "filters and human eyes.", "structure"))
    elif raw.count("%") >= 5:
        add(Evidence("heavy_encoding", 6, "Heavy percent-encoding",
                     f"{raw.count('%')} percent-encoded bytes in one URL.",
                     "structure"))
    if "//" in (parts.path or ""):
        add(Evidence("double_slash_path", 5, "Double slash in path",
                     "A '//' inside the path can confuse parsers and readers "
                     "about where the host ends.", "structure"))

    # --- combinations -------------------------------------------------------
    codes = {item.code for item in report.evidence}
    if "brand_impersonation" in codes and "credential_keywords" in codes:
        add(Evidence("combo_brand_credential", 16,
                     "Brand impersonation + credential bait",
                     "Imitating a brand and asking for account action in the "
                     "same URL is the phishing pattern itself.", "combo"))
    if ("ip_host" in codes or "url_shortener" in codes) and "credential_keywords" in codes:
        add(Evidence("combo_hidden_credential", 14,
                     "Hidden/raw host + credential bait",
                     "The destination is hidden or raw while the URL asks "
                     "for account action.", "combo"))
    if "brand_impersonation" in codes and "suspicious_tld" in codes:
        add(Evidence("combo_brand_tld", 8,
                     "Brand impersonation on a high-abuse TLD",
                     "A brand lookalike on a throwaway TLD is rarely an "
                     "accident.", "combo"))

    return report

import math
import unicodedata
from collections import Counter
from urllib.parse import urlparse

import tldextract

extractor = tldextract.TLDExtract(suffix_list_urls=())

COMMON_TLDS = {"com", "org", "net", "edu", "gov", "io", "co", "in", "uk", "de"}
KNOWN_BRANDS = {
    "google", "paypal", "apple", "amazon", "microsoft",
    "facebook", "instagram", "netflix", "github",
}
SUSPICIOUS_SUBDOMAIN_TOKENS = KNOWN_BRANDS | {"bank", "login", "signin", "verify", "secure", "update"}
SUSPICIOUS_DOMAIN_WORDS = {
    "login", "signin", "verify", "secure", "update", "support",
    "billing", "account", "auth", "refund", "wallet", "confirm", "password",
}
HOSTING_DOMAINS = {
    "workers.dev", "github.io", "godaddysites.com", "pantheonsite.io", "yolasite.com",
    "appspot.com", "blogspot.com", "wordpress.com", "netlify.app", "vercel.app",
    "firebaseapp.com", "web.app", "herokuapp.com", "pages.dev",
}

_LEET_MAPS = (
    str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a"}),
    str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a"}),
)
_CONFUSABLE_MAP = {
    "\u0430": "a", "\u0435": "e", "\u0450": "e", "\u0451": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0457": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d",
    "\u04cf": "l", "\u04c0": "l", "\u051b": "q", "\u051d": "w", "\u03b1": "a",
    "\u03b2": "b", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c2": "c", "\u03c4": "t", "\u03c5": "u",
    "\u03c7": "x", "\u0261": "g", "\u0131": "i", "\u0237": "j", "\u026a": "i",
    "\u028f": "y", "\u0251": "a", "\u025b": "e", "\u0260": "g", "\u029c": "h",
    "\u029f": "l", "\u1d04": "c", "\u1d05": "d", "\u1d07": "e", "\u1d0f": "o",
    "\u1d18": "p", "\u1d1b": "t", "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w",
    "\u1d22": "z", "\u0570": "h", "\u0578": "n", "\u057d": "u", "\u0581": "g",
    "\u0585": "o",
}
_CONFUSABLES = str.maketrans(_CONFUSABLE_MAP)

TEXT_COLS = ["tld_text", "subdomain_text", "domain_text", "path_text"]
NUM_COLS = [
    "host_length", "domain_length", "subdomain_length", "tld_length",
    "path_length", "query_length", "has_valid_tld", "num_dots",
    "num_hyphens", "num_digits", "num_subdomains", "num_slashes",
    "subdomain_domain_ratio", "domain_entropy", "digit_letter_switches", "has_non_ascii",
    "has_punycode", "has_mixed_script", "is_homograph", "has_tld_in_subdomain",
    "has_suspicious_subdomain", "is_known_brand", "is_typosquat_brand", "has_suspicious_domain_word",
    "is_hosting_subdomain", "has_at", "has_ip",
]
FEATURE_COLS = [*TEXT_COLS, *NUM_COLS]


def clean_url(url: str) -> str:
    """Normalize a raw URL string and ensure it has a scheme."""
    url = str(url).strip()
    return url if "://" in url else "http://" + url


def _safe_parse(url: str) -> tuple[str, str, str]:
    """Parse hostname, normalized path, and query even on malformed brackets."""
    try:
        parsed = urlparse(url)
    except ValueError:
        parsed = urlparse(url.replace("[", "").replace("]", ""))
    return (parsed.hostname or "").lower(), (parsed.path or "").rstrip("/"), (parsed.query or "")


def _shannon_entropy(text: str) -> float:
    """Measure character randomness in a domain label."""
    if not text:
        return 0.0
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in Counter(text).values()), 4)


def _decode_idna(host: str) -> str:
    """Decode Punycode (xn--) labels back to Unicode for uniform inspection."""
    if "xn--" not in host:
        return host
    out = []
    for lbl in host.split("."):
        if lbl.startswith("xn--"):
            try:
                lbl = lbl.encode("ascii").decode("idna").lower()
            except UnicodeError:
                pass
        out.append(lbl)
    return ".".join(out)


def _confusable_skeleton(text: str) -> str:
    """Map Unicode confusables and combining diacritics to their ASCII skeleton."""
    if not text or text.isascii():
        return text
    stripped = "".join(c for c in unicodedata.normalize("NFKD", text.lower()) if unicodedata.category(c) != "Mn")
    return stripped.translate(_CONFUSABLES)


def _has_mixed_script(host: str) -> int:
    """Detect labels mixing Unicode scripts (e.g. Latin + Cyrillic homograph spoofs)."""
    if not host or host.isascii():
        return 0
    return int(any(
        len({unicodedata.name(c, "").split()[0] for c in lbl if c.isalpha() and unicodedata.name(c, "")}) > 1
        for lbl in host.split(".")
    ))


def _is_edit_dist_one(a: str, b: str) -> bool:
    """Return True if strings a and b differ by exactly 1 insert, delete, or substitute."""
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        return sum(ca != cb for ca, cb in zip(a, b)) == 1
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = j = diffs = 0
    while i < len(short) and j < len(long_):
        if short[i] != long_[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def _is_typosquat_brand(domain: str) -> int:
    """Detect brand lookalikes (e.g. paypa1-support, gogle) while allowing exact brands."""
    if not domain or domain in KNOWN_BRANDS:
        return 0
    parts = [p for p in _confusable_skeleton(domain).split("-") if p]
    candidates = {
        s
        for p in parts
        for t in _LEET_MAPS
        for s in (p, p.translate(t), p.replace("rn", "m"), p.translate(t).replace("rn", "m"))
    }
    if any(c in KNOWN_BRANDS for c in candidates):
        return 1
    return int(any(len(c) >= 4 and _is_edit_dist_one(c, b) for c in candidates for b in KNOWN_BRANDS))


def _is_homograph_attack(unicode_host: str, suffix: str, has_mixed_script: int) -> int:
    """Catch mixed-script, Punycode-encoded, and whole-script confusable spoofs."""
    if has_mixed_script:
        return 1
    if not unicode_host or unicode_host.isascii():
        return 0
    for lbl in unicode_host.split("."):
        if not lbl or lbl.isascii():
            continue
        sk = _confusable_skeleton(lbl)
        if sk == lbl:
            continue
        if _is_typosquat_brand(lbl) or any(p in SUSPICIOUS_DOMAIN_WORDS for p in sk.split("-")):
            return 1
        if sk.isascii() and suffix.isascii() and any(c in _CONFUSABLE_MAP for c in lbl):
            return 1
    return 0


def extraction_features(url: str) -> dict:
    """Extract text and structural URL features with zero external runtime files."""
    raw = str(url).strip()
    normalized = clean_url(raw)
    raw_host, path, query = _safe_parse(normalized)
    unicode_host = _decode_idna(raw_host)
    ext = extractor(f"http://{unicode_host}" if unicode_host else normalized)

    sub = ext.subdomain.lower()
    subdomain = "" if sub == "www" else sub.removeprefix("www.")
    domain = ext.domain.lower()
    suffix = ext.suffix.lower()
    host = ".".join(p for p in (subdomain, domain, suffix) if p) or unicode_host
    sub_parts = [p for p in subdomain.split(".") if p]

    try:
        ascii_host = unicode_host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = raw_host

    has_mixed_script = _has_mixed_script(unicode_host)
    is_homograph = _is_homograph_attack(unicode_host, suffix, has_mixed_script)
    is_hosting = (f"{domain}.{suffix}" if domain and suffix else domain) in HOSTING_DOMAINS
    is_common_tld = suffix in COMMON_TLDS or (suffix.startswith(("co.", "com.")) and suffix.split(".", 1)[1] in COMMON_TLDS)

    return {
        "tld_text": suffix or "__invalid__",
        "subdomain_text": subdomain or "__none__",
        "domain_text": domain or "__none__",
        "path_text": f"{path}?{query}" if query else (path or "__none__"),
        "host_length": len(host),
        "domain_length": len(domain),
        "subdomain_length": len(subdomain),
        "tld_length": len(suffix),
        "path_length": len(path),
        "query_length": len(query),
        "has_valid_tld": int(bool(suffix)),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(c.isdigit() for c in host),
        "num_subdomains": len(sub_parts),
        "num_slashes": path.count("/"),
        "subdomain_domain_ratio": round(len(subdomain) / max(len(domain), 1), 4),
        "domain_entropy": _shannon_entropy(domain),
        "digit_letter_switches": sum(1 for a, b in zip(domain, domain[1:]) if a.isdigit() != b.isdigit()),
        "has_non_ascii": int(not unicode_host.isascii()),
        "has_punycode": int(any(l.startswith("xn--") for l in ascii_host.split(".")) or any(l.startswith("xn--") for l in raw_host.split("."))),
        "has_mixed_script": has_mixed_script,
        "is_homograph": is_homograph,
        "has_tld_in_subdomain": int(any(p in COMMON_TLDS for p in sub_parts)),
        "has_suspicious_subdomain": int(any(t in subdomain for t in SUSPICIOUS_SUBDOMAIN_TOKENS)),
        "is_known_brand": int(domain in KNOWN_BRANDS and is_common_tld and not is_hosting and not is_homograph and "@" not in raw),
        "is_typosquat_brand": _is_typosquat_brand(domain),
        "has_suspicious_domain_word": int(any(p in SUSPICIOUS_DOMAIN_WORDS for p in domain.split("-"))),
        "is_hosting_subdomain": int(is_hosting and bool(subdomain)),
        "has_at": int("@" in raw),
        "has_ip": int(bool(domain) and domain.replace(".", "").isdigit()),
    }

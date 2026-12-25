from urllib.parse import urlparse
import tldextract

extractor = tldextract.TLDExtract(suffix_list_urls=())

COMMON_TLDS = {"com", "org", "net", "edu", "gov", "io", "co", "in", "uk", "de"}
KNOWN_BRANDS = {
    "google", "paypal", "apple", "amazon", "microsoft",
    "facebook", "instagram", "netflix", "github",
}
SUSPICIOUS_SUBDOMAIN_TOKENS = KNOWN_BRANDS | {
    "bank", "login", "signin", "verify", "secure", "update",
}
SUSPICIOUS_DOMAIN_WORDS = {
    "login", "signin", "verify", "secure", "update", "support",
    "billing", "account", "auth", "refund", "wallet", "confirm", "password",
}

_LEET_L = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a"})
_LEET_I = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a"})

TEXT_COL = "tld_text"

NUM_COLS = [
    "host_length",
    "domain_length",
    "subdomain_length",
    "tld_length",
    "has_valid_tld",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_subdomains",
    "subdomain_domain_ratio",
    "has_tld_in_subdomain",
    "has_suspicious_subdomain",
    "is_typosquat_brand",
    "has_suspicious_domain_word",
    "has_at",
    "has_ip",
]

FEATURE_COLS = [TEXT_COL, *NUM_COLS]


def clean_url(url: str) -> str:
    """Normalize a raw URL string and ensure it has a scheme."""
    url = str(url).strip()
    if "://" not in url:
        url = "http://" + url
    return url


def _is_edit_dist_one(a: str, b: str) -> bool:
    """Return True if strings a and b differ by exactly 1 insert, delete, or substitute."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or a == b:
        return False
    if la == lb:
        return sum(ca != cb for ca, cb in zip(a, b)) == 1
    short, long_ = (a, b) if la < lb else (b, a)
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

    raw_parts = [p for p in domain.split("-") if p]
    candidates = set(raw_parts)
    for part in raw_parts:
        candidates.add(part.translate(_LEET_L))
        candidates.add(part.translate(_LEET_I))
        candidates.add(part.replace("rn", "m"))
        candidates.add(part.translate(_LEET_L).replace("rn", "m"))

    if any(cand in KNOWN_BRANDS for cand in candidates):
        return 1

    for cand in candidates:
        if len(cand) >= 4 and any(_is_edit_dist_one(cand, brand) for brand in KNOWN_BRANDS):
            return 1
    return 0


def _strip_www(subdomain: str) -> str:
    """Remove an optional leading 'www' label so www. and apex URLs match."""
    if subdomain == "www":
        return ""
    if subdomain.startswith("www."):
        return subdomain[4:]
    return subdomain


def extraction_features(url: str) -> dict:
    """Extract TLD text (for TF-IDF) and host/domain structural features from a URL."""
    url = clean_url(url)
    parsed = urlparse(url)
    ext = extractor(url)

    subdomain = _strip_www(ext.subdomain.lower())
    domain = ext.domain.lower()
    suffix = ext.suffix.lower()
    host = ".".join(part for part in (subdomain, domain, suffix) if part) or (parsed.hostname or "").lower()

    subdomain_parts = [part for part in subdomain.split(".") if part]
    domain_parts = [part for part in domain.split("-") if part]

    has_tld_in_subdomain = int(any(part in COMMON_TLDS for part in subdomain_parts))
    has_suspicious_subdomain = int(
        any(token in subdomain for token in SUSPICIOUS_SUBDOMAIN_TOKENS)
    )
    has_suspicious_domain_word = int(
        any(part in SUSPICIOUS_DOMAIN_WORDS for part in domain_parts)
    )

    return {
        TEXT_COL: suffix if suffix else "__invalid__",
        "host_length": len(host),
        "domain_length": len(domain),
        "subdomain_length": len(subdomain),
        "tld_length": len(suffix),
        "has_valid_tld": int(bool(suffix)),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(c.isdigit() for c in host),
        "num_subdomains": len(subdomain_parts),
        "subdomain_domain_ratio": round(len(subdomain) / max(len(domain), 1), 4),
        "has_tld_in_subdomain": has_tld_in_subdomain,
        "has_suspicious_subdomain": has_suspicious_subdomain,
        "is_typosquat_brand": _is_typosquat_brand(domain),
        "has_suspicious_domain_word": has_suspicious_domain_word,
        "has_at": int("@" in url),
        "has_ip": int(bool(domain) and domain.replace(".", "").isdigit()),
    }

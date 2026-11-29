from urllib.parse import urlparse
import tldextract

extractor = tldextract.TLDExtract(suffix_list_urls=())

COMMON_TLDS = {"com", "org", "net", "edu", "gov", "io", "co", "in", "uk", "de"}
SUSPICIOUS_SUBDOMAIN_TOKENS = {
    "google", "paypal", "apple", "amazon", "microsoft", "facebook",
    "instagram", "netflix", "bank", "login", "signin", "verify", "secure", "update",
}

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
    "is_https",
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


def extraction_features(url: str) -> dict:
    """Extract TLD text (for TF-IDF) and host/scheme structural features from a URL."""
    url = clean_url(url)
    parsed = urlparse(url)
    ext = extractor(url)

    host = (parsed.hostname or "").lower()
    subdomain = ext.subdomain.lower()
    domain = ext.domain.lower()
    suffix = ext.suffix.lower()

    subdomain_parts = [part for part in subdomain.split(".") if part]
    has_tld_in_subdomain = int(any(part in COMMON_TLDS for part in subdomain_parts))
    has_suspicious_subdomain = int(
        any(token in subdomain for token in SUSPICIOUS_SUBDOMAIN_TOKENS)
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
        "is_https": int(parsed.scheme.lower() == "https"),
        "has_at": int("@" in url),
        "has_ip": int(bool(domain) and domain.replace(".", "").isdigit()),
    }

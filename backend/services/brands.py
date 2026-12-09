"""Brand / TLD / domain heuristics shared by the authentication and URL analysers."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

try:  # tldextract is the primary implementation; a small fallback keeps the code importable.
    import tldextract

    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled snapshot, no network
except Exception:  # pragma: no cover
    _EXTRACT = None

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work", "loan", "men", "country",
    "kim", "science", "party", "review", "icu", "buzz", "rest", "monster", "zip", "mov", "cam",
    "bid", "stream", "download", "racing", "win", "date", "faith", "accountant", "cricket",
    "trade", "webcam", "gdn", "support", "cyou", "sbs", "cfd", "quest", "lol",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly",
    "shorturl.at", "tiny.cc", "bl.ink", "rb.gy", "t.ly", "lnkd.in", "s.id", "v.gd", "qr.ae",
    "trib.al", "shorte.st", "adf.ly", "bitly.com", "soo.gd", "clck.ru", "hyperurl.co", "urlz.fr",
}

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "yahoo.co.uk", "outlook.com",
    "hotmail.com", "hotmail.co.uk", "live.com", "msn.com", "aol.com", "icloud.com", "me.com",
    "proton.me", "protonmail.com", "mail.com", "gmx.com", "gmx.net", "yandex.com", "yandex.ru",
    "zoho.com", "mail.ru", "qq.com", "163.com", "126.com", "tutanota.com", "fastmail.com",
}

CORPORATE_WORDS = {
    "inc", "llc", "ltd", "corp", "corporation", "support", "security", "billing", "helpdesk",
    "help desk", "accounts", "accounting", "payroll", "department", "hr", "human resources",
    "it support", "administrator", "admin", "customer service", "service desk", "team", "bank",
}

# brand -> legitimate registered domains
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "office.com", "office365.com", "azure.com",
                  "sharepoint.com", "windows.com", "xbox.com", "skype.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com", "me.com", "itunes.com", "apple.news"),
    "google": ("google.com", "gmail.com", "googlemail.com", "youtube.com", "goo.gl", "withgoogle.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es",
               "amazon.ca", "amazon.com.au", "amazon.in", "amazon.co.jp", "amazonaws.com"),
    "netflix": ("netflix.com", "nflxext.com"),
    "facebook": ("facebook.com", "fb.com", "facebookmail.com", "meta.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com", "lnkd.in"),
    "twitter": ("twitter.com", "x.com", "t.co"),
    "dropbox": ("dropbox.com", "dropboxmail.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com", "adobesign.com"),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com", "usps.gov"),
    "chase": ("chase.com", "jpmorgan.com", "jpmorganchase.com"),
    "bank of america": ("bankofamerica.com", "bofa.com"),
    "wells fargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "barclays": ("barclays.com", "barclays.co.uk"),
    "santander": ("santander.com", "santander.co.uk"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "zoom": ("zoom.us", "zoom.com"),
    "slack": ("slack.com",),
    "github": ("github.com", "githubusercontent.com"),
    "spotify": ("spotify.com",),
    "ebay": ("ebay.com", "ebay.co.uk"),
    "walmart": ("walmart.com",),
    "okta": ("okta.com",),
    "salesforce": ("salesforce.com", "force.com"),
    "wetransfer": ("wetransfer.com",),
    "irs": ("irs.gov",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "telegram": ("telegram.org", "t.me"),
}

BRAND_ALIASES = {
    "office 365": "microsoft", "office365": "microsoft", "outlook": "microsoft", "onedrive": "microsoft",
    "azure": "microsoft", "icloud": "apple", "itunes": "apple", "gmail": "google", "youtube": "google",
    "aws": "amazon", "prime video": "amazon", "meta": "facebook", "bofa": "bank of america",
    "citi": "citibank", "jpmorgan": "chase", "us postal": "usps", "internal revenue service": "irs",
}

LEGIT_DOMAINS = {d for domains in BRANDS.values() for d in domains}

# registered label -> brand (e.g. "microsoftonline" -> "microsoft"), plus the brand name itself
BRAND_LABELS: dict[str, str] = {}
for _brand, _domains in BRANDS.items():
    BRAND_LABELS.setdefault(_brand.replace(" ", ""), _brand)
    for _d in _domains:
        BRAND_LABELS.setdefault(_d.split(".")[0], _brand)

_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s",
    "ј": "j", "ԁ": "d", "ӏ": "l", "ɡ": "g", "ο": "o", "ν": "v", "α": "a", "ι": "i", "τ": "t",
    "κ": "k", "ρ": "p", "υ": "u", "ɑ": "a", "ɩ": "i", "ʋ": "v", "ṇ": "n",
}
_WATCH_SUFFIXES = {"com", "net", "org", "info", "biz"}  # same label + one of these (unlisted) is suspicious


@dataclass
class LookalikeMatch:
    """A domain that imitates a known brand."""

    kind: str  # homoglyph | typosquat | brand-in-domain | brand-in-subdomain | brand-other-tld
    brand: str
    legit_domain: str

    def describe(self, domain: str) -> str:
        """Human readable explanation."""
        labels = {
            "homoglyph": "uses look-alike characters to imitate",
            "typosquat": "is a typo of",
            "brand-in-domain": "embeds the brand name of",
            "brand-in-subdomain": "puts the brand name in a sub-domain to imitate",
            "brand-other-tld": "reuses the brand name under another TLD to imitate",
        }
        return f"Lookalike domain '{domain}' {labels.get(self.kind, 'resembles')} {self.legit_domain}"


def split_domain(host: str) -> tuple[str, str, str]:
    """Return ``(subdomain, registrable label, public suffix)`` for ``host``."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return "", "", ""
    if _EXTRACT is not None:
        try:
            ext = _EXTRACT(host)
            return ext.subdomain, ext.domain, ext.suffix
        except Exception:  # pragma: no cover
            pass
    parts = host.split(".")  # fallback: naive heuristics
    if len(parts) == 1:
        return "", host, ""
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}:
        return ".".join(parts[:-3]), parts[-3], ".".join(parts[-2:])
    return ".".join(parts[:-2]), parts[-2], parts[-1]


def registered_domain(host: str) -> str:
    """Return the registrable domain (``a.b.example.co.uk`` -> ``example.co.uk``)."""
    _, label, suffix = split_domain(host)
    return f"{label}.{suffix}" if label and suffix else (label or host or "")


def is_free_mail(domain: str) -> bool:
    """True if the domain is a well-known free e-mail provider."""
    return registered_domain(domain) in FREE_MAIL


def is_idn(host: str) -> bool:
    """True if any label is punycode (``xn--``) or contains non-ASCII characters."""
    return any(label.startswith("xn--") for label in host.split(".")) or any(ord(c) > 127 for c in host)


def _to_unicode(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def _skeleton(label: str) -> str:
    folded = "".join(_CONFUSABLES.get(c, c) for c in label)
    folded = unicodedata.normalize("NFKD", folded)
    return "".join(c for c in folded if not unicodedata.combining(c)).lower()


def _ascii_variants(label: str) -> set[str]:
    """Candidate 'what was this meant to say' strings for digit / sequence substitutions."""
    variants = set()
    for one in ("l", "i"):
        base = label.replace("0", "o").replace("1", one).replace("3", "e").replace("4", "a")
        base = base.replace("5", "s").replace("7", "t").replace("8", "b").replace("|", "l").replace("$", "s")
        for candidate in (base, base.replace("rn", "m"), base.replace("vv", "w"), base.replace("cl", "d")):
            variants.add(candidate)
            variants.add(candidate.replace("-", ""))
    variants.add(label.replace("-", ""))
    return variants


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance."""
    if a == b:
        return 0
    if not a or not b:
        return max(len(a), len(b))
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def check_lookalike(host: str) -> Optional[LookalikeMatch]:
    """Return a :class:`LookalikeMatch` if ``host`` imitates a known brand, else ``None``."""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return None
    uni_host = _to_unicode(host)
    sub, label, suffix = split_domain(uni_host)
    if not label:
        return None
    registered = f"{label}.{suffix}" if suffix else label
    if registered in LEGIT_DOMAINS or registered_domain(host) in LEGIT_DOMAINS:
        return None

    skeleton = _skeleton(label)
    sub_tokens = [t for t in re.split(r"[-_.]", _skeleton(sub)) if t]
    label_tokens = [t for t in re.split(r"[-_]", skeleton) if t]
    variants = _ascii_variants(skeleton)
    suffix_tld = suffix.rsplit(".", 1)[-1] if suffix else ""

    for brand_label, brand in BRAND_LABELS.items():
        legit = BRANDS[brand][0]
        # identical label under a different suffix
        if skeleton == brand_label and label == brand_label:
            if suffix in _WATCH_SUFFIXES or suffix_tld in SUSPICIOUS_TLDS:
                return LookalikeMatch("brand-other-tld", brand, legit)
            continue
        if len(brand_label) >= 4 and (
            brand_label in (variants - {label})
            or any(brand_label in (_ascii_variants(t) - {t}) for t in label_tokens if len(t) >= 4)
        ):
            return LookalikeMatch("homoglyph", brand, legit)
        if len(brand_label) >= 5:
            limit = 1 if len(brand_label) < 8 else 2
            distance = levenshtein(skeleton, brand_label)
            if 0 < distance <= limit:
                return LookalikeMatch("typosquat", brand, legit)
        if len(brand_label) >= 3 and brand_label in label_tokens and skeleton != brand_label:
            return LookalikeMatch("brand-in-domain", brand, legit)
        if len(brand_label) >= 6 and skeleton != brand_label and (
            skeleton.startswith(brand_label) or skeleton.endswith(brand_label)
        ):
            return LookalikeMatch("brand-in-domain", brand, legit)
        if len(brand_label) >= 3 and brand_label in sub_tokens:
            return LookalikeMatch("brand-in-subdomain", brand, legit)
    return None


def find_brand_in_text(text: str) -> Optional[str]:
    """Return the brand whose name appears as a whole word in ``text`` (e.g. a display name)."""
    normalized = " " + re.sub(r"[^a-z0-9]+", " ", _skeleton(text or "").lower()).strip() + " "
    names = sorted(list(BRANDS) + list(BRAND_ALIASES), key=len, reverse=True)
    for name in names:
        if f" {name} " in normalized:
            return BRAND_ALIASES.get(name, name)
    return None


def is_legit_for_brand(brand: str, domain: str) -> bool:
    """True if ``domain`` (any sub-domain level) belongs to the genuine ``brand``."""
    return registered_domain(domain) in BRANDS.get(brand, ())

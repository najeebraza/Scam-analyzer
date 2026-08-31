import re
from urllib.parse import urlparse


def extract_urls(message):

    url_pattern = r"https?://\S+|www\.\S+"

    urls = re.findall(url_pattern, message)

    return urls


def analyze_url(url):

    score = 0
    reasons = []

    # Add http:// if URL starts with www
    if url.startswith("www."):
        url = "http://" + url

    parsed = urlparse(url)

    domain = parsed.netloc.lower()

    # ------------------------------------------
    # CHECK 1: HTTP instead of HTTPS
    # ------------------------------------------

    if parsed.scheme == "http":
        score += 10
        reasons.append("⚠️ URL does not use HTTPS")

    # ------------------------------------------
    # CHECK 2: IP ADDRESS INSTEAD OF DOMAIN
    # ------------------------------------------

    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

    if re.match(ip_pattern, domain):
        score += 25
        reasons.append("🚨 URL uses an IP address instead of a domain")

    # ------------------------------------------
    # CHECK 3: @ SYMBOL
    # ------------------------------------------

    if "@" in url:
        score += 20
        reasons.append("⚠️ URL contains '@'")

    # ------------------------------------------
    # CHECK 4: VERY LONG URL
    # ------------------------------------------

    if len(url) > 100:
        score += 10
        reasons.append("⚠️ Unusually long URL")

    # ------------------------------------------
    # CHECK 5: MANY SUBDOMAINS
    # ------------------------------------------

    if domain.count(".") >= 3:
        score += 10
        reasons.append("⚠️ URL contains many subdomains")

    # ------------------------------------------
    # CHECK 6: SUSPICIOUS WORDS IN URL
    # ------------------------------------------

    suspicious_words = [
        "login",
        "verify",
        "account",
        "secure",
        "update",
        "password",
        "wallet",
        "claim",
        "reward",
        "free"
    ]

    for word in suspicious_words:

        if word in url.lower():
            score += 5
            reasons.append(
                "⚠️ Suspicious URL keyword: " + word
            )

    # Maximum URL score
    if score > 100:
        score = 100

    return score, reasons, domain


def investigate_urls(message):

    urls = extract_urls(message)

    results = []

    for url in urls:

        score, reasons, domain = analyze_url(url)

        results.append({
            "url": url,
            "domain": domain,
            "score": score,
            "reasons": reasons
        })

    return results
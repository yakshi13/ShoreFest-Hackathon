import re
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
URGENT_TERMS = [
    "urgent", "immediately", "verify now", "account suspended",
    "limited time", "act now", "password expires", "within 24 hours"
]
RISKY_TERMS = [
    "gift card", "wire transfer", "bank details", "password",
    "social security", "one-time password", "otp", "recovery phrase"
]


def analyze_email(subject, body, forensic=None):
    text = f"{subject}\n{body}".lower()
    findings = []
    score = 0
    urls = URL_RE.findall(body)

    if urls:
        findings.append(f"Found {len(urls)} URL(s) in the email.")
        score += min(10 * len(urls), 25)

    for term in URGENT_TERMS:
        if term in text:
            findings.append(f"Urgency language detected: '{term}'.")
            score += 10

    for term in RISKY_TERMS:
        if term in text:
            findings.append(f"Sensitive-information or payment wording detected: '{term}'.")
            score += 10

    unusual_domains = []
    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        if host and (host.startswith("xn--") or host.count("-") >= 2 or host.endswith((".top", ".click", ".xyz", ".work"))):
            unusual_domains.append(host)
    if unusual_domains:
        findings.append("Potentially unusual link domain(s): " + ", ".join(sorted(set(unusual_domains))))
        score += 20

    if forensic:
        for item in forensic.get("items", []):
            if item["label"] in ("Sender mismatch", "Return-Path mismatch"):
                findings.append(item["label"] + ": " + item["value"])
                score += 15
        for method in ("spf", "dkim", "dmarc"):
            if forensic.get("auth", {}).get(method) in ("fail", "softfail", "permerror"):
                findings.append(f"Email authentication {method.upper()} result: {forensic['auth'][method]}.")
                score += 10

    if not findings:
        findings.append("No obvious indicators were found by these screening checks.")

    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return {"score": score, "level": level, "findings": findings, "urls": urls}

import ipaddress
import re
import json
import urllib.error
import urllib.request
from email.utils import parseaddr
from urllib.parse import urlparse
from difflib import SequenceMatcher

IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
BRAND_DOMAINS = {
    "google": "google.com", "microsoft": "microsoft.com",
    "paypal": "paypal.com", "amazon": "amazon.com",
    "apple": "apple.com", "jio": "jio.com", "unstop": "unstop.com",
}


def _domain(address):
    return address.rsplit("@", 1)[-1].strip(" >.").lower() if "@" in address else ""


def inspect_headers(message):
    findings = []
    ips = set()
    from_name, from_addr = parseaddr(str(message.get("From", "")))
    reply_name, reply_addr = parseaddr(str(message.get("Reply-To", "")))
    return_path_name, return_path_addr = parseaddr(str(message.get("Return-Path", "")))

    from_domain = _domain(from_addr)
    reply_domain = _domain(reply_addr)
    return_domain = _domain(return_path_addr)

    if from_addr:
        findings.append({"label": "From address", "value": from_addr, "status": "info"})
    if reply_addr:
        mismatch = bool(from_domain and reply_domain and from_domain != reply_domain)
        findings.append({"label": "Reply-To", "value": reply_addr, "status": "warning" if mismatch else "ok"})
        if mismatch:
            findings.append({"label": "Sender mismatch", "value": f"From domain {from_domain} differs from Reply-To domain {reply_domain}.", "status": "warning"})
    if return_path_addr:
        mismatch = bool(from_domain and return_domain and from_domain != return_domain)
        findings.append({"label": "Return-Path", "value": return_path_addr, "status": "warning" if mismatch else "ok"})
        if mismatch:
            findings.append({"label": "Return-Path mismatch", "value": f"Return-Path domain {return_domain} differs from From domain {from_domain}.", "status": "warning"})

    auth_values = message.get_all("Authentication-Results", [])
    auth_text = " ".join(str(x).lower() for x in auth_values)
    auth = {}
    for method in ("spf", "dkim", "dmarc"):
        match = re.search(r"\b" + method + r"\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_text)
        auth[method] = match.group(1) if match else "not provided"
        status = "ok" if auth[method] == "pass" else "warning" if auth[method] in ("fail", "softfail", "permerror") else "info"
        findings.append({"label": method.upper(), "value": auth[method], "status": status})

    received = message.get_all("Received", [])
    for header in received:
        for candidate in IP_RE.findall(str(header)):
            try:
                ip = ipaddress.ip_address(candidate)
                if ip.is_global:
                    ips.add(str(ip))
            except ValueError:
                pass
    findings.append({"label": "Received headers", "value": str(len(received)), "status": "info"})
    findings.append({"label": "Public IP addresses", "value": ", ".join(sorted(ips)) if ips else "No public IP extracted", "status": "info"})

    if not received:
        findings.append({"label": "Routing evidence", "value": "No Received headers were present; origin tracing is limited.", "status": "warning"})

    return {
        "items": findings,
        "ips": sorted(ips),
        "auth": auth,
        "received_count": len(received),
        "from_address": from_addr,
        "from_domain": from_domain,
        "reply_domain": reply_domain,
    }


def geolocate_public_ips(ips, max_lookups=5):
    """Return approximate geolocation for public IPs using ipapi.co.

    Only IP addresses already extracted from Received headers are passed to
    the provider. Lookup failures are reported as unavailable, never guessed.
    """
    results = []
    for raw_ip in list(dict.fromkeys(ips))[:max_lookups]:
        try:
            address = ipaddress.ip_address(raw_ip)
            if not address.is_global:
                continue
            url = f"https://ipapi.co/{raw_ip}/json/"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MailShield/1.0 (email-header-geolocation)"}
            )
            with urllib.request.urlopen(req, timeout=4) as response:
                data = json.loads(response.read(256 * 1024).decode("utf-8", errors="replace"))
            if data.get("error"):
                raise ValueError(data.get("reason") or "Lookup provider returned an error")
            latitude = data.get("latitude")
            longitude = data.get("longitude")
            try:
                latitude = float(latitude) if latitude is not None else None
                longitude = float(longitude) if longitude is not None else None
            except (TypeError, ValueError):
                latitude = longitude = None
            results.append({
                "ip": raw_ip,
                "city": data.get("city") or "Not available",
                "region": data.get("region") or "Not available",
                "country": data.get("country_name") or data.get("country") or "Not available",
                "isp": data.get("org") or data.get("asn") or "Not available",
                "latitude": latitude,
                "longitude": longitude,
                "status": "ok",
            })
        except (ValueError, urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            results.append({
                "ip": raw_ip,
                "city": "Lookup unavailable",
                "region": "Not available",
                "country": "Not available",
                "isp": "Not available",
                "latitude": None,
                "longitude": None,
                "status": "unavailable",
                "error": str(exc)[:140],
            })
    return results


def inspect_domains(urls, from_domain=""):
    items = []
    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue
        reason = []
        if host.startswith("xn--"):
            reason.append("internationalized/punycode hostname")
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
            reason.append("URL uses an IP address instead of a domain")
        if host.count("-") >= 2:
            reason.append("multiple hyphens in hostname")
        if host.endswith((".top", ".click", ".xyz", ".work")):
            reason.append("hostname uses a commonly abused generic TLD")
        for brand, legitimate in BRAND_DOMAINS.items():
            legit_root = legitimate.split(".")[0]
            host_root = host.split(".")[0].split("-")[0]
            similarity = SequenceMatcher(None, host_root, legit_root).ratio()
            if host != legitimate and 0.76 <= similarity < 0.95:
                reason.append(f"possible {brand.title()} lookalike (similarity {similarity:.0%}); verify manually")
                break
        if from_domain and host == from_domain:
            verdict = "same as sender domain"
        else:
            verdict = "; ".join(reason) if reason else "No basic pattern alert"
        items.append({"url": url, "domain": host, "assessment": verdict, "flagged": bool(reason)})
    return items

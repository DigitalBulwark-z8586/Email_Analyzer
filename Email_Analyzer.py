#!/usr/bin/env python3
"""
Simple Phishing Email Analyzer

Usage:
    python email_analyzer.py path/to/email.eml
"""

import sys
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Common free webmail providers
FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
}

# TLDs often seen in suspicious / low-reputation campaigns
SUSPICIOUS_TLDS = {
    ".ru", ".cn", ".su", ".tk", ".gq", ".ml", ".ga", ".cf",
    ".xyz", ".top", ".click", ".work", ".biz", ".zip", ".mov",
    ".rest", ".monster", ".support"
}


def load_email_from_file(path: str):
    """Load and parse a .eml file into an EmailMessage object."""
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    return msg


def extract_headers(msg):
    """Return a dict of interesting headers from the email."""
    headers = {
        "From": msg.get("From"),
        "To": msg.get("To"),
        "Reply-To": msg.get("Reply-To"),
        "Return-Path": msg.get("Return-Path"),
        "Subject": msg.get("Subject"),
        "Date": msg.get("Date"),
        "Message-ID": msg.get("Message-ID"),
        "Authentication-Results": msg.get("Authentication-Results"),
        "Received-SPF": msg.get("Received-SPF"),
    }
    return headers


def parse_sender(from_header: str):
    """
    Parse the From header into a (display_name, email_address, domain) tuple.
    """
    if not from_header:
        return None, None, None

    display_name, email_addr = parseaddr(from_header)
    if "@" in email_addr:
        local, _, domain = email_addr.rpartition("@")
    else:
        domain = None

    return display_name, email_addr, domain


def analyze_sender(display_name: str, email_addr: str, domain: str):
    """
    Perform basic checks on the sender and return a list of findings.
    """
    findings = []

    if not email_addr:
        findings.append("❗ Could not parse a valid sender email address.")
        return findings

    if not domain:
        findings.append(f"❗ Sender email address missing domain: {email_addr}")
        return findings

    # Check free webmail + "corporate-looking" display name
    if domain.lower() in FREE_WEBMAIL_DOMAINS and display_name:
        # Heuristic: display name has a space and a capitalized word -> might look corporate
        words = display_name.split()
        if any(len(w) > 3 and w[0].isupper() for w in words):
            findings.append(
                "⚠️ Display name looks like a company/person but sender uses a free webmail domain "
                f"({domain}). Possible impersonation attempt."
            )

    # Simple mismatch heuristic: if display name contains a word that doesn't appear in domain
    # (e.g., 'PayPal Support' but domain is 'random-mailer.com')
    if display_name:
        cleaned_name = re.sub(r"[^a-zA-Z0-9 ]", "", display_name).lower()
        name_tokens = [t for t in cleaned_name.split() if len(t) > 3]

        domain_core = domain.lower()
        domain_core = domain_core.replace("www.", "")

        if name_tokens and not any(token in domain_core for token in name_tokens):
            findings.append(
                "⚠️ Display name does not seem to match the sender domain. "
                "Check for possible spoofing or brand impersonation."
            )

    # Free webmail in general
    if domain.lower() in FREE_WEBMAIL_DOMAINS:
        findings.append(f"ℹ️ Sender is using a free webmail provider: {domain}.")

    return findings


def analyze_authentication(headers):
    """
    Look at SPF/DKIM/DMARC related headers and return a summary list.
    """
    findings = []
    auth_results = headers.get("Authentication-Results")
    received_spf = headers.get("Received-SPF")

    if auth_results:
        findings.append("Authentication-Results header present:")
        findings.append(f"    {auth_results}")

        if "spf=fail" in auth_results.lower():
            findings.append("❗ SPF appears to have FAILED based on Authentication-Results.")
        elif "spf=softfail" in auth_results.lower():
            findings.append("⚠️ SPF SOFTFAIL in Authentication-Results.")
        elif "spf=pass" in auth_results.lower():
            findings.append("✅ SPF PASS indicated in Authentication-Results.")

        if "dkim=fail" in auth_results.lower():
            findings.append("❗ DKIM appears to have FAILED.")
        elif "dkim=pass" in auth_results.lower():
            findings.append("✅ DKIM PASS indicated.")

        if "dmarc=fail" in auth_results.lower():
            findings.append("❗ DMARC appears to have FAILED.")
        elif "dmarc=pass" in auth_results.lower():
            findings.append("✅ DMARC PASS indicated.")
    else:
        findings.append("ℹ️ No Authentication-Results header found.")

    if received_spf:
        findings.append("Received-SPF header present:")
        findings.append(f"    {received_spf}")
        if "fail" in received_spf.lower():
            findings.append("❗ Received-SPF suggests SPF FAILURE.")
        elif "pass" in received_spf.lower():
            findings.append("✅ Received-SPF suggests SPF PASS.")
    else:
        findings.append("ℹ️ No Received-SPF header found.")

    return findings


def get_email_body_text(msg):
    """
    Extract a combined text representation of the email body.

    We gather text/plain and text/html parts into one big string
    for URL extraction. HTML is not fully cleaned; we just strip tags.
    """
    parts = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                try:
                    text = part.get_content()
                except Exception:
                    # Fallback for bytes payloads
                    payload = part.get_payload(decode=True)
                    if payload:
                        text = payload.decode("utf-8", errors="ignore")
                    else:
                        text = ""

                if ctype == "text/html":
                    # Very naive HTML tag removal
                    text = re.sub(r"<[^>]+>", " ", text)
                parts.append(text)
    else:
        try:
            text = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True)
            text = payload.decode("utf-8", errors="ignore") if payload else ""
        parts.append(text)

    return "\n".join(parts)


def extract_urls(text: str):
    """
    Extract URLs from text using a simple regex.

    This will catch typical http/https links.
    """
    if not text:
        return []

    # Simple URL regex (not perfect, but good enough for triage)
    url_pattern = re.compile(r"https?://[^\s\"')<>]+", re.IGNORECASE)
    urls = re.findall(url_pattern, text)
    return list(dict.fromkeys(urls))  # de-duplicate while preserving order


def analyze_url(url: str):
    """
    Return (domain, findings_for_this_url) for a single URL.
    """
    findings = []
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        findings.append("❗ Could not parse hostname from URL.")
        return None, findings

    # Check TLD
    hostname_lower = hostname.lower()
    tld = "." + hostname_lower.split(".")[-1]
    if any(hostname_lower.endswith(tld_candidate) for tld_candidate in SUSPICIOUS_TLDS):
        findings.append(
            f"⚠️ URL uses suspicious or low-reputation TLD ({tld}). "
            "Verify legitimacy before clicking."
        )

    # IP address in URL instead of domain (very simple check)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname_lower):
        findings.append("⚠️ URL uses a raw IP address instead of a domain. May be suspicious.")

    return hostname_lower, findings

def safe_print(value=""):
    """Safely print strings by replacing characters PowerShell cannot display."""
    if value is None:
        value = ""
    value = str(value)

    try:
        print(value)
    except UnicodeEncodeError:
        # Fallback: replace characters that can't be encoded with '?'
        encoding = sys.stdout.encoding or "cp1252"
        cleaned = value.encode(encoding, errors="replace").decode(encoding, errors="replace")
        print(cleaned)


def print_report(headers, sender_info, sender_findings, auth_findings, urls, url_analysis):
    print("=" * 70)
    safe_print("EMAIL HEADER SUMMARY")
    print("=" * 70)
    safe_print(f"From           : {headers.get('From')}")
    safe_print(f"Reply-To       : {headers.get('Reply-To')}")
    safe_print(f"Return-Path    : {headers.get('Return-Path')}")
    safe_print(f"To             : {headers.get('To')}")
    safe_print(f"Subject        : {headers.get('Subject')}")
    safe_print(f"Date           : {headers.get('Date')}")
    safe_print(f"Message-ID     : {headers.get('Message-ID')}")
    print()

    display_name, email_addr, domain = sender_info
    safe_print("Parsed Sender:")
    safe_print(f"  Display Name : {display_name}")
    safe_print(f"  Email        : {email_addr}")
    safe_print(f"  Domain       : {domain}")
    print()

    print("=== SENDER ANALYSIS ===")
    if sender_findings:
        for f in sender_findings:
            safe_print(f" - {f}")
    else:
        safe_print(" - No obvious sender issues detected by basic heuristics.")
    print()

    print("=== AUTHENTICATION (SPF/DKIM/DMARC) ===")
    for f in auth_findings:
        safe_print(f" - {f}")
    print()

    print("=== URL ANALYSIS ===")
    if not urls:
        safe_print("No URLs found in email body.")
    else:
        for idx, url in enumerate(urls, start=1):
            hostname, findings = url_analysis[url]
            safe_print(f"[{idx}] {url}")
            if hostname:
                safe_print(f"    Domain: {hostname}")
            if findings:
                for f in findings:
                    safe_print(f"    - {f}")
            else:
                safe_print("    - No obvious URL issues detected by basic heuristics.")
            print()

    print("=" * 70)
    safe_print("NOTE: This tool uses simple heuristics and is for triage only. ")
    safe_print("Always follow your organization's phishing response procedures.")
    print("=" * 70)


def main():
    if len(sys.argv) != 2:
        safe_print("Usage: python email_analyzer.py path/to/email.eml")
        sys.exit(1)

    eml_path = sys.argv[1]

    try:
        msg = load_email_from_file(eml_path)
    except FileNotFoundError:
        safe_print(f"Error: File not found: {eml_path}")
        sys.exit(1)
    except Exception as e:
        safe_print(f"Error parsing email file: {e}")
        sys.exit(1)

    headers = extract_headers(msg)

    # Sender analysis
    display_name, email_addr, domain = parse_sender(headers.get("From"))
    sender_info = (display_name, email_addr, domain)
    sender_findings = analyze_sender(display_name, email_addr, domain)

    # SPF/DKIM/DMARC
    auth_findings = analyze_authentication(headers)

    # URL analysis
    body_text = get_email_body_text(msg)
    urls = extract_urls(body_text)

    url_analysis = {}
    for url in urls:
        hostname, findings = analyze_url(url)
        url_analysis[url] = (hostname, findings)

    # Print report
    print_report(headers, sender_info, sender_findings, auth_findings, urls, url_analysis)


if __name__ == "__main__":
    main()

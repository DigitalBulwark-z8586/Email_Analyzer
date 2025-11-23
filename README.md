# Email_Analyzer

🛡️ Phishing Email Analyzer (Python)

A lightweight Tier 1 SOC triage tool that parses .eml files, extracts email headers, evaluates sender authenticity, checks SPF/DKIM/DMARC results (if present), extracts URLs, and flags common phishing indicators.
Built specifically to demonstrate SOC, cybersecurity, and ISSO-level analysis skills.

🚀 Features
✔ Comprehensive Email Header Extraction

Extracts the most relevant forensic fields:

From

Reply-To

Return-Path

To

Subject

Date

Message-ID

Authentication-Results

Received-SPF

✔ Sender Reputation & Impersonation Analysis

Detects red flags such as:

Free webmail senders posing as corporate identities

Display name vs domain mismatches

Suspicious naming patterns

Missing or malformed sender fields

✔ SPF, DKIM, and DMARC Evaluation

If present, the analyzer interprets:

SPF → pass / fail / softfail

DKIM → pass / fail

DMARC → pass / fail

Useful for identifying spoofed or unauthorized senders.

✔ URL Extraction & Threat Indicators

Pulls URLs from both text/plain and text/html sections:

Detects all http:// and https:// URLs

Flags suspicious TLDs (.ru, .cn, .xyz, .zip, .mov, etc.)

Identifies URLs using raw IP addresses

Highlights domains used in phishing campaigns

✔ Windows-Safe Unicode Output

Emails often include emojis or special characters that can break PowerShell’s cp1252 encoding.
This analyzer uses a safe UTF-8 fallback print handler to avoid crashes.

🧰 Technology Stack

Python 3

Standard Library Only (no external dependencies)

MIME parsing

Regex-based URL detection

Defensive coding for Windows output safety

📦 Installation

Clone the repository:

git clone https://github.com/<your-username>/Email_Analyzer.git
cd Email_Analyzer


Verify Python:

python --version


On Windows, you may need:

py --version

▶️ Usage

Place any .eml file into the project directory.

Run the analyzer:

python email_analyzer.py suspicious_email.eml


or on Windows:

py email_analyzer.py suspicious_email.eml

📋 Example Output
======================================================================
EMAIL HEADER SUMMARY
======================================================================
From           : Example Corp <support@examplecorp.com>
Reply-To       : None
Return-Path    : <bounce@mail.examplecorp.com>
To             : analyst@example.com
Subject        : Action Required: Password Expiring Soon ⚠️
Date           : Wed, 13 Nov 2024 08:20:00 -0500
Message-ID     : <12345@examplecorp.com>

Sender Analysis:
 - Display name does not match sender domain. Possible impersonation.
 - Sender uses free webmail provider.

URL Analysis:
[1] https://malicious-domain.xyz/verify
    Domain: malicious-domain.xyz
    - URL uses suspicious TLD (.xyz)

🎯 SOC & Cybersecurity Relevance

This project demonstrates real-world SOC Tier 1 / Tier 2 triage capabilities:

🧠 Email Forensics

Parsing headers, identifying red flags, understanding authentication mechanisms.

🧪 Threat Analysis

Identifying suspicious domains, TLDs, and sender impersonation.

🛠 Automation Skills

Python scripting, MIME parsing, data extraction, URL parsing.

🔐 Security Engineering

Understanding of SPF, DKIM, DMARC trust models.

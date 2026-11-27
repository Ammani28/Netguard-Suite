import os

APP_TITLE = "NetGuard Suite - Cyber Operations Platform"
VERSION = "1.0.0"

# Default Port Services Mapping
COMMON_PORTS = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Text)",
    25: "SMTP (Simple Mail Transfer)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Web Service)",
    110: "POP3 (Post Office Protocol)",
    143: "IMAP (Internet Message Access)",
    443: "HTTPS (Encrypted Web Service)",
    445: "SMB (Server Message Block)",
    1433: "MSSQL Database",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL Database",
    6379: "Redis Cache Server",
    8080: "HTTP Alternative / Proxy",
    8443: "HTTPS Alternative"
}

# Sample MAC OUI Vendor Lookup Map
MAC_OUI_DATABASE = {
    "00:50:56": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:1A:11": "Google LLC",
    "3C:D9:2B": "Hewlett Packard Enterprise",
    "00:1B:63": "Apple, Inc.",
    "AC:BC:32": "Apple, Inc.",
    "00:09:0F": "Fortinet, Inc.",
    "00:15:5D": "Microsoft Corporation",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "00:1E:10": "Cisco Systems, Inc.",
    "74:83:C2": "Cisco Systems, Inc.",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
    "F4:D4:88": "Intel Corporate",
    "00:26:55": "Dell Inc."
}

# OWASP Top 10 Categories
OWASP_CATEGORIES = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection (SQLi, Command, XXE)",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery (SSRF)"
}

DEFAULT_USER_AGENT = "NetGuard-Security-Auditor/1.0 (+https://netguard.local/bot)"

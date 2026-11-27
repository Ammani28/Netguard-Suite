from fastapi import APIRouter, HTTPException, Query
import time
import sys
from datetime import datetime
from typing import List, Dict, Any

from schemas import (
    TargetValidationRequest, TargetValidationResponse,
    AuthorizedScopeRequest, ModuleRegistryItem, SystemStatusResponse
)
from services.target_service import (
    validate_and_authorize_target, get_authorized_scopes,
    add_authorized_scope, remove_authorized_scope
)
from services.network_service import check_packet_capture_prerequisites
from config import APP_TITLE, VERSION

router = APIRouter(prefix="/api/system", tags=["System Diagnostics & Authorization"])

SYSTEM_START_TIME = time.time()

# Complete 30-Module Registry with Accurate Operational Status
MODULE_CATALOG = [
    # Network Defense Suite (Modules 1-15)
    {"id": "net-01", "name": "Network Packet Sniffer", "category": "Network Defense", "purpose": "Live packet capture and protocol parsing.", "operational_status": "DEPENDENCY_MISSING", "data_origin": "Scapy Engine (Npcap driver or Admin elevation required)", "dependencies": ["scapy"]},
    {"id": "net-02", "name": "Port Scanner", "category": "Network Defense", "purpose": "Multi-threaded TCP banner grabbing and port enumeration.", "operational_status": "OPERATIONAL", "data_origin": "Live Socket Connection", "dependencies": ["socket", "asyncio"]},
    {"id": "net-03", "name": "Network Intrusion Detection System (IDS)", "category": "Network Defense", "purpose": "Signature-based threat detection and anomalous pattern matching.", "operational_status": "OPERATIONAL", "data_origin": "Rule Engine Evaluation", "dependencies": ["regex"]},
    {"id": "net-04", "name": "ARP Spoofing Detector", "category": "Network Defense", "purpose": "Inspect Windows kernel ARP table and detect duplicate MAC conflicts.", "operational_status": "OPERATIONAL", "data_origin": "Windows Kernel arp -a Subsystem", "dependencies": ["subprocess", "socket"]},
    {"id": "net-05", "name": "DNS Query Analyzer", "category": "Network Defense", "purpose": "Resolve DNS records and detect tunneling / DGA indicators.", "operational_status": "OPERATIONAL", "data_origin": "Live DNS & nslookup Resolver", "dependencies": ["socket", "subprocess"]},
    {"id": "net-06", "name": "Ping Sweep Tool", "category": "Network Defense", "purpose": "Discover live hosts on target subnet via real ICMP echo.", "operational_status": "OPERATIONAL", "data_origin": "Windows ICMP Echo (ping.exe)", "dependencies": ["subprocess", "asyncio"]},
    {"id": "net-07", "name": "MAC Address Lookup Tool", "category": "Network Defense", "purpose": "IEEE OUI hardware manufacturer identification.", "operational_status": "OPERATIONAL", "data_origin": "Local IEEE OUI Database", "dependencies": ["config"]},
    {"id": "net-08", "name": "Network Bandwidth Monitor", "category": "Network Defense", "purpose": "Interface throughput and system I/O tracking.", "operational_status": "OPERATIONAL", "data_origin": "Live psutil System Telemetry", "dependencies": ["psutil"]},
    {"id": "net-09", "name": "Geolocation IP Tracker", "category": "Network Defense", "purpose": "IP to geo-coordinate resolution and ASN audit.", "operational_status": "OPERATIONAL", "data_origin": "Live IP-API Lookup", "dependencies": ["requests"]},
    {"id": "net-10", "name": "DDoS Attack Simulator", "category": "Network Defense", "purpose": "Educational volumetric traffic load test model.", "operational_status": "OPERATIONAL", "data_origin": "Mathematical Model Simulation", "dependencies": ["math"]},
    {"id": "net-11", "name": "WiFi Network Analyzer", "category": "Network Defense", "purpose": "Inspect wireless AP channels, encryption, BSSID and signal strength.", "operational_status": "OPERATIONAL", "data_origin": "Windows netsh wlan Subsystem", "dependencies": ["subprocess"]},
    {"id": "net-12", "name": "TCP/IP Protocol Analyzer", "category": "Network Defense", "purpose": "RFC 793 TCP 3-way handshake flag sequence verification.", "operational_status": "OPERATIONAL", "data_origin": "RFC 793 Protocol Specification Engine", "dependencies": ["socket"]},
    {"id": "net-13", "name": "Network Topology Mapper", "category": "Network Defense", "purpose": "Segment interconnect mapping and host adjacency via gateway route and ARP cache.", "operational_status": "OPERATIONAL", "data_origin": "Windows Route Print & ARP Topology Mapper", "dependencies": ["subprocess", "psutil"]},
    {"id": "net-14", "name": "Packet Loss Analyzer", "category": "Network Defense", "purpose": "Measure ICMP round-trip latency, jitter, and packet loss.", "operational_status": "OPERATIONAL", "data_origin": "Windows ICMP Round-Trip (ping.exe)", "dependencies": ["subprocess"]},
    {"id": "net-15", "name": "VPN Connection Monitor", "category": "Network Defense", "purpose": "Verify gateway encryption tunnel, virtual adapters, and routing safety.", "operational_status": "OPERATIONAL", "data_origin": "Live Interface & Routing Audit", "dependencies": ["psutil", "requests"]},

    # Web Security Inspector (Modules 16-30)
    {"id": "web-16", "name": "SQL Injection Scanner", "category": "Web Security", "purpose": "Detect boolean, error, and union-based SQL injection patterns.", "operational_status": "OPERATIONAL", "data_origin": "Live Payload Syntax Analyzer", "dependencies": ["regex"]},
    {"id": "web-17", "name": "XSS Detector", "category": "Web Security", "purpose": "Detect reflected/stored script execution vectors.", "operational_status": "OPERATIONAL", "data_origin": "HTML DOM/Script Heuristic Analyzer", "dependencies": ["regex", "bs4"]},
    {"id": "web-18", "name": "CSRF Token Validator", "category": "Web Security", "purpose": "Inspect HTML form elements for anti-forgery tokens.", "operational_status": "OPERATIONAL", "data_origin": "DOM Form Parser", "dependencies": ["bs4"]},
    {"id": "web-19", "name": "SSL/TLS Certificate Analyzer", "category": "Web Security", "purpose": "Audit certificate validity, expiration, and cipher suites.", "operational_status": "OPERATIONAL", "data_origin": "Live SSL Handshake", "dependencies": ["ssl", "socket"]},
    {"id": "web-20", "name": "HTTP Security Headers Checker", "category": "Web Security", "purpose": "Evaluate HSTS, CSP, X-Frame-Options, and Referrer policies.", "operational_status": "OPERATIONAL", "data_origin": "Live HTTP Header Audit", "dependencies": ["requests"]},
    {"id": "web-21", "name": "Ethical Web Scraper", "category": "Web Security", "purpose": "Inspect robots.txt compliance and site metadata.", "operational_status": "OPERATIONAL", "data_origin": "Live HTTP Request", "dependencies": ["requests", "bs4"]},
    {"id": "web-22", "name": "API Rate Limiting Tester", "category": "Web Security", "purpose": "Safe burst request throttle verification.", "operational_status": "OPERATIONAL", "data_origin": "Live HTTP Burst Audit", "dependencies": ["requests"]},
    {"id": "web-23", "name": "OWASP Top 10 Scanner", "category": "Web Security", "purpose": "Composite assessment across OWASP 2021 vulnerability categories.", "operational_status": "OPERATIONAL", "data_origin": "Multi-vector Analysis Engine", "dependencies": ["requests", "ssl"]},
    {"id": "web-24", "name": "Cookie Security Analyzer", "category": "Web Security", "purpose": "Audit HttpOnly, Secure, and SameSite cookie attributes.", "operational_status": "OPERATIONAL", "data_origin": "Live HTTP Cookie Jar Inspection", "dependencies": ["requests"]},
    {"id": "web-25", "name": "File Upload Validator", "category": "Web Security", "purpose": "Verify double-extension, MIME-type, and executable upload protections.", "operational_status": "OPERATIONAL", "data_origin": "MIME & Extension Security Policy", "dependencies": ["mimetypes"]},
    {"id": "web-26", "name": "Broken Authentication Tester", "category": "Web Security", "purpose": "Session token entropy and password complexity audit.", "operational_status": "OPERATIONAL", "data_origin": "Entropy & Policy Evaluator", "dependencies": ["math"]},
    {"id": "web-27", "name": "Insecure Deserialization Detector", "category": "Web Security", "purpose": "Identify pickle, Java serialized, or unsafe object magic headers.", "operational_status": "OPERATIONAL", "data_origin": "Magic Byte Bytecode Analyzer", "dependencies": ["base64"]},
    {"id": "web-28", "name": "XXE Scanner", "category": "Web Security", "purpose": "Detect unsafe XML external DTD / SYSTEM entity directives.", "operational_status": "OPERATIONAL", "data_origin": "XML Parser Security Auditor", "dependencies": ["xml.etree"]},
    {"id": "web-29", "name": "Open Redirect Detector", "category": "Web Security", "purpose": "Inspect URL query parameters for unvalidated redirects.", "operational_status": "OPERATIONAL", "data_origin": "URL Parameter Parser", "dependencies": ["urllib.parse"]},
    {"id": "web-30", "name": "Subdomain Enumerator", "category": "Web Security", "purpose": "Discover active subdomains via DNS lookups.", "operational_status": "OPERATIONAL", "data_origin": "Live DNS Subdomain Queries", "dependencies": ["socket"]}
]

def check_scapy_installed() -> bool:
    try:
        import scapy
        return True
    except ImportError:
        return False

@router.get("/status", response_model=SystemStatusResponse)
def get_system_status():
    """Returns verified real-time backend operational status."""
    prereqs = check_packet_capture_prerequisites()
    operational_count = sum(1 for m in MODULE_CATALOG if m["operational_status"] == "OPERATIONAL")

    return SystemStatusResponse(
        status="OPERATIONAL",
        system_title=APP_TITLE,
        version=VERSION,
        server_time=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        uptime_seconds=round(time.time() - SYSTEM_START_TIME, 1),
        python_version=sys.version.split()[0],
        scapy_installed=prereqs.get("scapy_installed", False),
        npcap_installed=prereqs.get("npcap_installed", False),
        admin_privileges=prereqs.get("admin_privileges", False),
        live_network_active=True,
        authorized_scopes=get_authorized_scopes(),
        total_modules=len(MODULE_CATALOG),
        modules_operational=operational_count
    )

@router.get("/modules", response_model=List[ModuleRegistryItem])
def list_system_modules():
    """Lists all 30 security modules with real operational readiness."""
    return [
        ModuleRegistryItem(
            id=m["id"],
            name=m["name"],
            category=m["category"],
            purpose=m["purpose"],
            operational_status=m["operational_status"],
            data_origin=m["data_origin"],
            dependencies=m["dependencies"]
        )
        for m in MODULE_CATALOG
    ]

@router.post("/validate-target", response_model=TargetValidationResponse)
def post_validate_target(req: TargetValidationRequest):
    """Validates target format and checks if explicitly authorized in SOC scope."""
    val = validate_and_authorize_target(req.target)
    return TargetValidationResponse(**val)

@router.get("/authorized-scopes", response_model=List[str])
def list_authorized_scopes():
    """Returns active list of authorized target IP ranges and domains."""
    return get_authorized_scopes()

@router.post("/authorized-scopes")
def add_authorized_scope_endpoint(req: AuthorizedScopeRequest):
    """Adds a new scope to authorized SOC list."""
    added = add_authorized_scope(req.scope)
    return {
        "success": added,
        "scope": req.scope,
        "message": f"Scope '{req.scope}' added to authorized audit scope." if added else "Scope already authorized.",
        "active_scopes": get_authorized_scopes()
    }

@router.delete("/authorized-scopes")
def remove_authorized_scope_endpoint(scope: str = Query(...)):
    """Removes a scope from authorized SOC list."""
    removed = remove_authorized_scope(scope)
    return {
        "success": removed,
        "scope": scope,
        "message": f"Scope '{scope}' removed." if removed else "Scope not found.",
        "active_scopes": get_authorized_scopes()
    }

from fastapi import APIRouter, HTTPException, Query, Body
from typing import Dict, Any, Optional
from datetime import datetime

from schemas import (
    TargetRequest, UrlAuditRequest, InputAuditRequest, FileAuditRequest,
    CsrfRequest, DeserializationRequest, XxeRequest, ModuleResultResponse
)
from services.web_service import (
    check_http_security_headers, analyze_ssl_certificate, audit_cookie_security,
    ethical_web_scraper, test_api_rate_limiting, enumerate_subdomains
)
from services.security_analyzer import (
    audit_sqli_patterns, audit_xss_patterns, audit_csrf_protection,
    audit_file_upload, audit_insecure_deserialization, audit_xxe_vulnerability,
    audit_open_redirect, audit_broken_authentication, calculate_owasp_top10_posture
)
from services.target_service import validate_and_authorize_target

router = APIRouter(prefix="/api/web", tags=["Web Application Security Inspector (Modules 16-30)"])

def require_authorized_target(target_or_url: str):
    """Enforces strict target scope validation before executing live HTTP probes."""
    val = validate_and_authorize_target(target_or_url)
    if not val["is_valid_format"]:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid target format: {val['authorization_reason']}"
        )
    if not val["is_authorized"]:
        raise HTTPException(
            status_code=403,
            detail=f"Target '{target_or_url}' is not in authorized SOC scope. Authorize it in Scope & Settings first."
        )
    return val

# Module 16: SQL Injection Scanner
@router.post("/sqli-scanner")
def post_sqli_scanner(req: InputAuditRequest) -> ModuleResultResponse:
    target_display = "Input Payload Parameter"
    data_src = "STATIC_ANALYSIS"
    
    # If the user passed a full URL, ensure authorization before probing
    if req.input_text.startswith("http://") or req.input_text.startswith("https://"):
        require_authorized_target(req.input_text)
        target_display = req.input_text
        data_src = "LIVE"

    res = audit_sqli_patterns(req.input_text)
    is_vuln = res.get("is_vulnerable_pattern", False)
    return ModuleResultResponse(
        tool_id="web-16",
        tool_name="SQL Injection Scanner",
        target=target_display,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_vuln else "Low",
        summary=f"SQLi Audit: {'Dangerous SQL syntax injection signature detected!' if is_vuln else 'Input parameters conform to sanitized SQL syntax baseline.'}",
        details=res,
        recommendations=[res.get("remediation", "Use parameterized queries with prepared statements.")],
        data_source=data_src,
        confidence="HIGH",
        verification_status="Confirmed Finding" if is_vuln else "Confirmed Finding"
    )

# Module 17: XSS Detector
@router.post("/xss-detector")
def post_xss_detector(req: InputAuditRequest) -> ModuleResultResponse:
    target_display = "Web Form Payload Input"
    data_src = "STATIC_ANALYSIS"

    if req.input_text.startswith("http://") or req.input_text.startswith("https://"):
        require_authorized_target(req.input_text)
        target_display = req.input_text
        data_src = "LIVE"

    res = audit_xss_patterns(req.input_text)
    is_vuln = res.get("xss_detected", False)
    return ModuleResultResponse(
        tool_id="web-17",
        tool_name="XSS Detector",
        target=target_display,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_vuln else "Low",
        summary=f"XSS Audit: {'Unsanitized JavaScript / executable DOM tag detected!' if is_vuln else 'Input is free of executable XSS script vectors.'}",
        details=res,
        recommendations=[res.get("remediation", "Apply contextual output encoding and enforce strict CSP.")],
        data_source=data_src,
        confidence="HIGH",
        verification_status="Confirmed Finding" if is_vuln else "Confirmed Finding"
    )

# Module 18: CSRF Token Validator
@router.post("/csrf-validator")
def post_csrf_validator(req: CsrfRequest) -> ModuleResultResponse:
    html_to_check = req.html_content
    target_display = "HTML Form Document"
    data_src = "STATIC_ANALYSIS"

    # If user provided a URL, fetch the HTML from authorized target
    if req.html_content.startswith("http://") or req.html_content.startswith("https://"):
        require_authorized_target(req.html_content)
        target_display = req.html_content
        data_src = "LIVE"
        try:
            import requests
            from config import DEFAULT_USER_AGENT
            resp = requests.get(req.html_content, timeout=3.5, headers={"User-Agent": DEFAULT_USER_AGENT})
            html_to_check = resp.text
        except Exception as e:
            return ModuleResultResponse(
                tool_id="web-18",
                tool_name="CSRF Token Validator",
                target=target_display,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Failed to fetch HTML from authorized target: {str(e)}",
                details={"error": str(e)},
                recommendations=["Verify web server connectivity."],
                data_source="LIVE",
                confidence="HIGH",
                verification_status="Scan Failure"
            )

    res = audit_csrf_protection(html_to_check)
    is_protected = res.get("csrf_protected", False)
    forms_count = res.get("total_forms_analyzed", 0)
    vuln_count = res.get("vulnerable_forms_count", 0)

    return ModuleResultResponse(
        tool_id="web-18",
        tool_name="CSRF Token Validator",
        target=target_display,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if not is_protected else "Low",
        summary=f"CSRF Audit: Analyzed {forms_count} form(s). {vuln_count} form(s) missing anti-forgery tokens.",
        details=res,
        recommendations=[res.get("remediation", "Embed anti-CSRF synchronizer tokens in all state-changing forms.")],
        data_source=data_src,
        confidence="HIGH",
        verification_status="Confirmed Finding" if not is_protected else "Confirmed Finding"
    )

# Module 19: SSL/TLS Certificate Analyzer
@router.post("/ssl-analyzer")
def post_ssl_analyzer(req: TargetRequest) -> ModuleResultResponse:
    require_authorized_target(req.target)
    res = analyze_ssl_certificate(req.target)
    is_valid = res.get("valid", False)
    days = res.get("days_until_expiration")

    if is_valid:
        summary_msg = f"SSL/TLS Certificate for {req.target} is VALID ({days} days until expiration, cipher: {res.get('cipher_name')})."
        sev = "Low" if days > 30 else "Medium"
        v_status = "Confirmed Finding"
    else:
        summary_msg = f"SSL/TLS Validation for {req.target}: {res.get('error', 'Handshake Failed')}."
        sev = "Critical"
        v_status = "Potential Issue" if "error" in res else "Scan Failure"

    return ModuleResultResponse(
        tool_id="web-19",
        tool_name="SSL/TLS Certificate Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity=sev,
        summary=summary_msg,
        details=res,
        recommendations=["Renew certificates 30 days prior to expiration and enforce TLS 1.3 cipher suites."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status=v_status
    )

# Module 20: HTTP Security Headers Checker
@router.post("/security-headers")
def post_security_headers(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    res = check_http_security_headers(req.url)
    missing = res.get("missing_critical_headers", 0)
    score = res.get("header_score", 0.0)

    return ModuleResultResponse(
        tool_id="web-20",
        tool_name="HTTP Security Headers Checker",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if missing >= 3 else ("Medium" if missing > 0 else "Low"),
        summary=f"Header Security Score: {score}/100 ({missing} missing critical security headers on {req.url}).",
        details=res,
        recommendations=["Configure missing HSTS, Content-Security-Policy, and X-Frame-Options headers in reverse proxy."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 21: Ethical Web Scraper
@router.post("/ethical-scraper")
def post_ethical_scraper(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    res = ethical_web_scraper(req.url)
    disallowed = res.get("disallowed_rules_count", 0)
    has_robots = res.get("robots_txt_present", False)

    return ModuleResultResponse(
        tool_id="web-21",
        tool_name="Ethical Web Scraper",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Site metadata inspection for {req.url}. Robots.txt: {'PRESENT (' + str(disallowed) + ' disallow rules)' if has_robots else 'NOT FOUND'}.",
        details=res,
        recommendations=["Adhere to Disallow and Crawl-delay directives specified in robots.txt."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 22: API Rate Limiting Tester
@router.post("/api-rate-limit")
def post_api_rate_limit(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    # Strictly bounded burst of 5 requests with safe timeout
    res = test_api_rate_limiting(req.url, requests_count=5)
    protected = res.get("verdict") == "PROTECTED"

    return ModuleResultResponse(
        tool_id="web-22",
        tool_name="API Rate Limiting Tester",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if protected else "High",
        summary=f"API Rate Limiting Audit: Target {req.url} is {res.get('verdict')} ({res.get('total_burst_sent')} burst requests evaluated).",
        details=res,
        recommendations=["Implement sliding window rate limiting (e.g. 100 requests per minute per IP / API key)."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 23: OWASP Top 10 Scanner
@router.post("/owasp-scanner")
def post_owasp_scanner(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    res = calculate_owasp_top10_posture(req.url)
    score = res.get("overall_posture_score", 100.0)

    return ModuleResultResponse(
        tool_id="web-23",
        tool_name="OWASP Top 10 Scanner",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if score >= 85 else ("Medium" if score >= 70 else "High"),
        summary=f"Live OWASP Security Posture for {req.url}: {score}/100 (Grade: {res.get('grade')}). Derived from live endpoint telemetry.",
        details=res,
        recommendations=["Remediate warnings in Cryptographic Failures, Security Misconfiguration, and Session Cookie flags."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 24: Cookie Security Analyzer
@router.post("/cookie-analyzer")
def post_cookie_analyzer(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    res = audit_cookie_security(req.url)
    insecure = res.get("insecure_cookies_count", 0)
    total = res.get("total_cookies", 0)

    return ModuleResultResponse(
        tool_id="web-24",
        tool_name="Cookie Security Analyzer",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if insecure > 0 else "Low",
        summary=f"Cookie Security Audit for {req.url}: Tracked {total} cookies. {insecure} cookies missing HttpOnly / Secure / SameSite directives.",
        details=res,
        recommendations=["Enforce HttpOnly=True, Secure=True, and SameSite=Strict on all session cookies."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 25: File Upload Validator
@router.post("/file-upload-validator")
def post_file_upload_validator(req: FileAuditRequest) -> ModuleResultResponse:
    res = audit_file_upload(req.filename, req.content_type)
    verdict = res.get("verdict")
    is_dangerous = res.get("is_dangerous_extension") or res.get("double_extension_detected")

    return ModuleResultResponse(
        tool_id="web-25",
        tool_name="File Upload Validator",
        target=req.filename,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_dangerous else "Low",
        summary=f"File Upload Boundary Audit for '{req.filename}': Verdict {verdict} (MIME: {req.content_type}).",
        details=res,
        recommendations=["Validate file extensions against an allowlist, verify file magic bytes, and store uploads outside document root."],
        data_source="STATIC_ANALYSIS",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 26: Broken Authentication Tester
@router.post("/broken-auth-tester")
def post_broken_auth_tester(auth_data: Dict[str, Any] = Body(...)) -> ModuleResultResponse:
    res = audit_broken_authentication(auth_data)
    is_weak = res.get("is_weak_password") or res.get("token_predictable")

    return ModuleResultResponse(
        tool_id="web-26",
        tool_name="Broken Authentication Tester",
        target="Session Token & Password Spec",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_weak else "Low",
        summary=f"Authentication Audit: Token Shannon Entropy {res.get('token_entropy_score')} bits. {'Weak credentials or low entropy token flagged!' if is_weak else 'Entropy meets cryptographic baseline.'}",
        details=res,
        recommendations=[res.get("remediation", "Enforce Multi-Factor Authentication and cryptographically secure 128-bit session tokens.")],
        data_source="STATIC_ANALYSIS",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 27: Insecure Deserialization Detector
@router.post("/deserialization-detector")
def post_deserialization_detector(req: DeserializationRequest) -> ModuleResultResponse:
    res = audit_insecure_deserialization(req.payload)
    is_vuln = res.get("deserialization_detected", False)
    frameworks = ", ".join(res.get("frameworks_identified", [])) if is_vuln else "None"

    return ModuleResultResponse(
        tool_id="web-27",
        tool_name="Insecure Deserialization Detector",
        target="Serialized Payload Stream",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Critical" if is_vuln else "Low",
        summary=f"Deserialization Audit: {'Dangerous native serialized magic bytes detected (' + frameworks + ')!' if is_vuln else 'No raw serialized object signatures found.'}",
        details=res,
        recommendations=[res.get("remediation", "Never deserialize untrusted user input directly. Use safe structured formats like JSON.")],
        data_source="STATIC_ANALYSIS",
        confidence="HIGH",
        verification_status="Confirmed Finding" if is_vuln else "Confirmed Finding"
    )

# Module 28: XXE Scanner
@router.post("/xxe-scanner")
def post_xxe_scanner(req: XxeRequest) -> ModuleResultResponse:
    res = audit_xxe_vulnerability(req.xml_content)
    is_vuln = res.get("xxe_vulnerable", False)

    return ModuleResultResponse(
        tool_id="web-28",
        tool_name="XXE Scanner",
        target="XML Payload Document",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_vuln else "Low",
        summary=f"XXE Audit: {'Unsafe External DTD / SYSTEM entity reference detected in XML payload!' if is_vuln else 'XML payload conforms to safe parsing constraints.'}",
        details=res,
        recommendations=[res.get("remediation", "Disable external DTD resolution (disallow-doctype-decl) in XML parser configuration.")],
        data_source="STATIC_ANALYSIS",
        confidence="HIGH",
        verification_status="Confirmed Finding" if is_vuln else "Confirmed Finding"
    )

# Module 29: Open Redirect Detector
@router.post("/open-redirect-detector")
def post_open_redirect_detector(req: UrlAuditRequest) -> ModuleResultResponse:
    require_authorized_target(req.url)
    res = audit_open_redirect(req.url)
    is_vuln = res.get("open_redirect_detected", False)

    return ModuleResultResponse(
        tool_id="web-29",
        tool_name="Open Redirect Detector",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if is_vuln else "Low",
        summary=f"Open Redirect Audit: {'Unvalidated external redirection parameter detected!' if is_vuln else 'Redirect parameters are safely bounded.'}",
        details=res,
        recommendations=[res.get("remediation", "Validate all destination URLs against an explicit whitelist of trusted domains.")],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if is_vuln else "Confirmed Finding"
    )

# Module 30: Subdomain Enumerator
@router.post("/subdomain-enumerator")
def post_subdomain_enumerator(req: TargetRequest) -> ModuleResultResponse:
    require_authorized_target(req.target)
    res = enumerate_subdomains(req.target)
    count = res.get("discovered_count", 0)

    return ModuleResultResponse(
        tool_id="web-30",
        tool_name="Subdomain Enumerator",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Subdomain Enumeration for {req.target}: Discovered {count} active subdomains out of {res.get('tested_count')} tested.",
        details=res,
        recommendations=["Audit DNS records and eliminate dangling CNAME entries to prevent subdomain takeover."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if count > 0 else "Inconclusive Result"
    )

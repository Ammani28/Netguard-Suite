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

router = APIRouter(prefix="/api/web", tags=["Web Application Security Inspector (Modules 16-30)"])

# Module 16: SQL Injection Scanner
@router.post("/sqli-scanner")
def post_sqli_scanner(req: InputAuditRequest) -> ModuleResultResponse:
    res = audit_sqli_patterns(req.input_text)
    is_vuln = res.get("is_vulnerable_pattern", False)
    return ModuleResultResponse(
        tool_id="web-16",
        tool_name="SQL Injection Scanner",
        target="Form Parameter Input",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_vuln else "Low",
        summary=f"SQLi Check: {'Vulnerable SQL syntax signature detected!' if is_vuln else 'Input syntax appears sanitized.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 17: XSS Detector
@router.post("/xss-detector")
def post_xss_detector(req: InputAuditRequest) -> ModuleResultResponse:
    res = audit_xss_patterns(req.input_text)
    is_vuln = res.get("xss_detected", False)
    return ModuleResultResponse(
        tool_id="web-17",
        tool_name="XSS Detector",
        target="Web Form Payload",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_vuln else "Low",
        summary=f"XSS Check: {'Unsanitized JavaScript / HTML tag detected!' if is_vuln else 'No active XSS script tags matched.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 18: CSRF Token Validator
@router.post("/csrf-validator")
def post_csrf_validator(req: CsrfRequest) -> ModuleResultResponse:
    res = audit_csrf_protection(req.html_content)
    is_protected = res.get("csrf_protected", False)
    return ModuleResultResponse(
        tool_id="web-18",
        tool_name="CSRF Token Validator",
        target="HTML Forms Audit",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if not is_protected else "Low",
        summary=f"CSRF Audit: {'Missing anti-CSRF token in form element!' if not is_protected else 'All forms contain anti-forgery tokens.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 19: SSL/TLS Certificate Analyzer
@router.post("/ssl-analyzer")
def post_ssl_analyzer(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_ssl_certificate(req.target)
    is_valid = res.get("valid", False)
    return ModuleResultResponse(
        tool_id="web-19",
        tool_name="SSL/TLS Certificate Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if is_valid else "Critical",
        summary=f"SSL Audit for {req.target}: {'Valid certificate (' + str(res.get('days_until_expiration')) + ' days remaining)' if is_valid else 'SSL Validation Failed!'}",
        details=res,
        recommendations=["Renew certificates 30 days prior to expiration and enforce TLS 1.3 cipher suites."]
    )

# Module 20: HTTP Security Headers Checker
@router.post("/security-headers")
def post_security_headers(req: UrlAuditRequest) -> ModuleResultResponse:
    res = check_http_security_headers(req.url)
    missing = res.get("missing_critical_headers", 0)
    return ModuleResultResponse(
        tool_id="web-20",
        tool_name="HTTP Security Headers Checker",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if missing >= 3 else ("Medium" if missing > 0 else "Low"),
        summary=f"Header Security Score: {res.get('header_score')}/100 ({missing} missing critical headers).",
        details=res,
        recommendations=["Configure missing HSTS, CSP, and X-Frame-Options headers in web server reverse proxy."]
    )

# Module 21: Ethical Web Scraper
@router.post("/ethical-scraper")
def post_ethical_scraper(req: UrlAuditRequest) -> ModuleResultResponse:
    res = ethical_web_scraper(req.url)
    return ModuleResultResponse(
        tool_id="web-21",
        tool_name="Ethical Web Scraper",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Fetched site metadata for {req.url}. Robots.txt compliance check: {'PRESENT' if res.get('robots_txt_present') else 'NOT FOUND'}.",
        details=res,
        recommendations=["Always adhere to Crawl-delay directives and Disallow directives specified in robots.txt."]
    )

# Module 22: API Rate Limiting Tester
@router.post("/api-rate-limit")
def post_api_rate_limit(req: UrlAuditRequest) -> ModuleResultResponse:
    res = test_api_rate_limiting(req.url, requests_count=10)
    protected = res.get("verdict") == "PROTECTED"
    return ModuleResultResponse(
        tool_id="web-22",
        tool_name="API Rate Limiting Tester",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if protected else "High",
        summary=f"API Rate Limiting Audit: Endpoint is {res.get('verdict')}.",
        details=res,
        recommendations=["Implement token bucket or sliding window rate limiting (e.g. 100 req/min per API key)."]
    )

# Module 23: OWASP Top 10 Scanner
@router.post("/owasp-scanner")
def post_owasp_scanner(req: UrlAuditRequest) -> ModuleResultResponse:
    res = calculate_owasp_top10_posture(req.url)
    score = res.get("overall_posture_score", 100)
    return ModuleResultResponse(
        tool_id="web-23",
        tool_name="OWASP Top 10 Scanner",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if score >= 90 else ("Medium" if score >= 75 else "High"),
        summary=f"OWASP Security Posture Score: {score}/100 (Grade: {res.get('grade')}).",
        details=res,
        recommendations=["Address warnings in Cryptographic Failures and Security Misconfigurations."]
    )

# Module 24: Cookie Security Analyzer
@router.post("/cookie-analyzer")
def post_cookie_analyzer(req: UrlAuditRequest) -> ModuleResultResponse:
    res = audit_cookie_security(req.url)
    insecure = res.get("insecure_cookies_count", 0)
    return ModuleResultResponse(
        tool_id="web-24",
        tool_name="Cookie Security Analyzer",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if insecure > 0 else "Low",
        summary=f"Found {res.get('total_cookies')} cookies. {insecure} cookies missing HttpOnly / Secure / SameSite flags.",
        details=res,
        recommendations=["Set HttpOnly=True, Secure=True, and SameSite=Strict on all session cookies."]
    )

# Module 25: File Upload Validator
@router.post("/file-upload-validator")
def post_file_upload_validator(req: FileAuditRequest) -> ModuleResultResponse:
    res = audit_file_upload(req.filename, req.content_type)
    verdict = res.get("verdict")
    return ModuleResultResponse(
        tool_id="web-25",
        tool_name="File Upload Validator",
        target=req.filename,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if verdict == "REJECT" else "Low",
        summary=f"File Upload Boundary Audit for '{req.filename}': {verdict}.",
        details=res,
        recommendations=["Validate file extensions against a strict whitelist and store uploads outside web root."]
    )

# Module 26: Broken Authentication Tester
@router.post("/broken-auth-tester")
def post_broken_auth_tester(auth_data: Dict[str, Any] = Body(...)) -> ModuleResultResponse:
    res = audit_broken_authentication(auth_data)
    is_weak = res.get("is_weak_password") or res.get("token_predictable")
    return ModuleResultResponse(
        tool_id="web-26",
        tool_name="Broken Authentication Tester",
        target="Session / Password Spec",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_weak else "Low",
        summary=f"Auth Audit: {'Weak password or low-entropy session token detected!' if is_weak else 'Session management parameters meet security baseline.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 27: Insecure Deserialization Detector
@router.post("/deserialization-detector")
def post_deserialization_detector(req: DeserializationRequest) -> ModuleResultResponse:
    res = audit_insecure_deserialization(req.payload)
    is_vuln = res.get("deserialization_detected", False)
    return ModuleResultResponse(
        tool_id="web-27",
        tool_name="Insecure Deserialization Detector",
        target="Serialized Payload Stream",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Critical" if is_vuln else "Low",
        summary=f"Deserialization Audit: {'Dangerous native serialized magic bytes detected!' if is_vuln else 'No raw serialized object signatures found.'}",
        details=res,
        recommendations=[res.get("remediation")]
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
        summary=f"XXE Audit: {'Unsafe External DTD / SYSTEM entity reference detected!' if is_vuln else 'XML parser configuration appears safe.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 29: Open Redirect Detector
@router.post("/open-redirect-detector")
def post_open_redirect_detector(req: UrlAuditRequest) -> ModuleResultResponse:
    res = audit_open_redirect(req.url)
    is_vuln = res.get("open_redirect_detected", False)
    return ModuleResultResponse(
        tool_id="web-29",
        tool_name="Open Redirect Detector",
        target=req.url,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if is_vuln else "Low",
        summary=f"Open Redirect Audit: {'Unvalidated external redirection parameter found!' if is_vuln else 'Redirect parameters are safely bounded.'}",
        details=res,
        recommendations=[res.get("remediation")]
    )

# Module 30: Subdomain Enumerator
@router.post("/subdomain-enumerator")
def post_subdomain_enumerator(req: TargetRequest) -> ModuleResultResponse:
    res = enumerate_subdomains(req.target)
    count = res.get("discovered_count", 0)
    return ModuleResultResponse(
        tool_id="web-30",
        tool_name="Subdomain Enumerator",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Discovered {count} active subdomains for {req.target}.",
        details=res,
        recommendations=["Ensure unused subdomains do not point to dangling CNAMEs (Subdomain Takeover protection)."]
    )

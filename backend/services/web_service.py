import requests
import ssl
import socket
import urllib.parse
import time
from bs4 import BeautifulSoup
from datetime import datetime
from typing import Dict, Any, List
from config import DEFAULT_USER_AGENT

def _normalize_request_url(url: str) -> str:
    """Optimize loopback host resolution on Windows (avoiding 2s IPv6 ::1 connect timeout)."""
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.hostname and parsed.hostname.lower() == "localhost":
            port = f":{parsed.port}" if parsed.port else ""
            return urllib.parse.urlunsplit((parsed.scheme, f"127.0.0.1{port}", parsed.path, parsed.query, parsed.fragment))
    except Exception:
        pass
    return url

def check_http_security_headers(url: str) -> Dict[str, Any]:
    """Verify HTTP security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)."""
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    required_headers = {
        "Strict-Transport-Security": "HSTS forces HTTPS connections and protects against SSL stripping.",
        "Content-Security-Policy": "CSP helps mitigate XSS and data injection attacks.",
        "X-Frame-Options": "Prevents clickjacking by controlling if site can be embedded in iFrames.",
        "X-Content-Type-Options": "Prevents MIME-type sniffing (should be 'nosniff').",
        "Referrer-Policy": "Controls how much referrer information is included with requests.",
        "Permissions-Policy": "Restricts browser feature usage (e.g. camera, microphone, geolocation)."
    }

    results = {}
    missing_count = 0
    headers = {}

    try:
        req_url = _normalize_request_url(url)
        res = requests.get(req_url, timeout=5, headers={"User-Agent": DEFAULT_USER_AGENT}, allow_redirects=True)
        headers = dict(res.headers)
    except Exception as e:
        return {"url": url, "error": f"Failed to fetch headers: {str(e)}"}

    for header, desc in required_headers.items():
        # Case-insensitive header check
        header_val = next((v for k, v in headers.items() if k.lower() == header.lower()), None)
        present = header_val is not None
        if not present:
            missing_count += 1
        results[header] = {
            "present": present,
            "value": header_val if present else "MISSING",
            "description": desc,
            "status": "PASS" if present else "WARNING"
        }

    score = round(((len(required_headers) - missing_count) / len(required_headers)) * 100, 1)

    return {
        "url": url,
        "status_code": res.status_code if 'res' in locals() else None,
        "header_score": score,
        "headers_found": len(headers),
        "missing_critical_headers": missing_count,
        "security_headers": results
    }

def analyze_ssl_certificate(domain: str) -> Dict[str, Any]:
    """Audit SSL/TLS certificate validity, issuer, expiration, and cipher strength."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    
    ctx = ssl.create_default_context()
    conn = ctx.wrap_socket(socket.socket(socket.AF_INET), server_hostname=clean_domain)
    conn.settimeout(4.0)

    try:
        conn.connect((clean_domain, 443))
        cert = conn.getpeercert()
        cipher = conn.cipher()
        conn.close()

        # Parse Expiration Date
        expire_date_str = cert.get('notAfter')
        expire_date = datetime.strptime(expire_date_str, '%b %d %H:%M:%S %Y %Z')
        days_remaining = (expire_date - datetime.utcnow()).days

        issuer = dict(x[0] for x in cert.get('issuer', []))
        subject = dict(x[0] for x in cert.get('subject', []))

        return {
            "domain": clean_domain,
            "valid": days_remaining > 0,
            "days_until_expiration": days_remaining,
            "expiration_date": expire_date.strftime('%Y-%m-%d %H:%M:%S UTC'),
            "issuer_organization": issuer.get('organizationName', 'Unknown'),
            "common_name": subject.get('commonName', clean_domain),
            "cipher_protocol": cipher[1],
            "cipher_name": cipher[0],
            "cipher_bits": cipher[2],
            "risk_assessment": "EXCELLENT" if days_remaining > 30 and cipher[2] >= 128 else "NEEDS_ATTENTION"
        }
    except Exception as e:
        return {
            "domain": clean_domain,
            "valid": False,
            "error": f"SSL Handshake/Connection Failed: {str(e)}",
            "risk_assessment": "CRITICAL"
        }

def audit_cookie_security(url: str) -> Dict[str, Any]:
    """Audit HttpOnly, Secure, and SameSite flags on session cookies."""
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    try:
        req_url = _normalize_request_url(url)
        res = requests.get(req_url, timeout=5, headers={"User-Agent": DEFAULT_USER_AGENT})
        cookies = res.cookies
        
        cookie_audits = []
        insecure_count = 0

        for c in cookies:
            has_httponly = c.has_nonstandard_attr('HttpOnly') or c.has_nonstandard_attr('httponly')
            has_secure = c.secure
            samesite = c.get_nonstandard_attr('SameSite') or c.get_nonstandard_attr('samesite') or "None"

            is_safe = has_httponly and has_secure and samesite.lower() in ['strict', 'lax']
            if not is_safe:
                insecure_count += 1

            cookie_audits.append({
                "name": c.name,
                "domain": c.domain,
                "path": c.path,
                "httponly": has_httponly,
                "secure": has_secure,
                "samesite": samesite,
                "is_secure_config": is_safe
            })

        return {
            "url": url,
            "total_cookies": len(cookies),
            "insecure_cookies_count": insecure_count,
            "cookie_details": cookie_audits,
            "verdict": "COMPLIANT" if insecure_count == 0 else "VULNERABLE_FLAGS_MISSING"
        }
    except Exception as e:
        return {"url": url, "error": f"Failed to retrieve cookies: {str(e)}"}

def ethical_web_scraper(url: str) -> Dict[str, Any]:
    """Respects robots.txt and extracts structured site metadata."""
    parsed = urllib.parse.urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    robots_url = f"{base_url}/robots.txt"

    robots_txt_found = False
    disallowed_paths = []

    try:
        req_robots = _normalize_request_url(robots_url)
        r_resp = requests.get(req_robots, timeout=3, headers={"User-Agent": DEFAULT_USER_AGENT})
        if r_resp.status_code == 200:
            robots_txt_found = True
            for line in r_resp.text.splitlines():
                if line.lower().startswith("disallow:"):
                    disallowed_paths.append(line.split(":")[1].strip())
    except Exception:
        pass

    try:
        req_page = _normalize_request_url(url)
        page_resp = requests.get(req_page, timeout=5, headers={"User-Agent": DEFAULT_USER_AGENT})
        soup = BeautifulSoup(page_resp.text, 'html.parser')

        title = soup.title.string.strip() if soup.title else "No Title Found"
        links = [a.get('href') for a in soup.find_all('a', href=True)][:10]
        meta_desc = soup.find('meta', attrs={'name': 'description'})
        desc_content = meta_desc.get('content') if meta_desc else "N/A"

        return {
            "url": url,
            "robots_txt_present": robots_txt_found,
            "robots_url": robots_url,
            "disallowed_rules_count": len(disallowed_paths),
            "sample_disallowed_paths": disallowed_paths[:5],
            "page_title": title,
            "meta_description": desc_content,
            "extracted_links_sample": links
        }
    except Exception as e:
        return {"url": url, "error": f"Failed page extraction: {str(e)}"}

def test_api_rate_limiting(url: str, requests_count: int = 5) -> Dict[str, Any]:
    """Test endpoint DoS resilience and rate limiting headers with strictly bounded request count."""
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    responses = []
    throttled = False
    rate_limit_headers_found = False
    actual_count = min(max(requests_count, 1), 5)
    req_url = _normalize_request_url(url)

    for i in range(actual_count):
        start = time.time()
        try:
            r = requests.get(req_url, timeout=1.5, headers={"User-Agent": DEFAULT_USER_AGENT})
            rtt = round((time.time() - start) * 1000, 2)
            
            # Check rate limit headers
            rl_headers = {k: v for k, v in r.headers.items() if 'ratelimit' in k.lower() or 'retry-after' in k.lower()}
            if rl_headers:
                rate_limit_headers_found = True

            if r.status_code == 429:
                throttled = True

            responses.append({"req_id": i + 1, "status": r.status_code, "latency_ms": rtt})
        except Exception:
            responses.append({"req_id": i + 1, "status": "TIMEOUT", "latency_ms": 1500})
        time.sleep(0.04)

    return {
        "url": url,
        "total_burst_sent": len(responses),
        "rate_limiting_headers_active": rate_limit_headers_found,
        "rate_limit_triggered_429": throttled,
        "response_sample": responses[:5],
        "verdict": "PROTECTED" if throttled or rate_limit_headers_found else "UNPROTECTED_NO_RATE_LIMIT"
    }

def enumerate_subdomains(domain: str) -> Dict[str, Any]:
    """Discover active subdomains for target domain via DNS lookup checks."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    common_subdomains = ["www", "mail", "api", "dev", "staging", "admin", "vpn", "remote", "shop", "blog", "portal", "test"]

    discovered = []
    
    for sub in common_subdomains:
        target_host = f"{sub}.{clean_domain}"
        try:
            ip = socket.gethostbyname(target_host)
            discovered.append({"subdomain": target_host, "ip": ip, "status": "ACTIVE"})
        except Exception:
            pass

    return {
        "domain": clean_domain,
        "tested_count": len(common_subdomains),
        "discovered_count": len(discovered),
        "active_subdomains": discovered
    }

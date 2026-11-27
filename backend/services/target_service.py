import ipaddress
import re
from typing import Dict, Any, List

# Pre-configured authorized baseline scopes
DEFAULT_AUTHORIZED_SCOPES = [
    "127.0.0.1",
    "::1",
    "localhost",
    "192.168.1.0/24",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "example.com",
    "httpbin.org",
    "scanme.nmap.org"
]

# In-memory user-authorized scope list
AUTHORIZED_SCOPES_REGISTRY: List[str] = list(DEFAULT_AUTHORIZED_SCOPES)

def get_authorized_scopes() -> List[str]:
    return list(AUTHORIZED_SCOPES_REGISTRY)

def add_authorized_scope(scope: str) -> bool:
    clean = scope.strip()
    if clean and clean not in AUTHORIZED_SCOPES_REGISTRY:
        AUTHORIZED_SCOPES_REGISTRY.append(clean)
        return True
    return False

def remove_authorized_scope(scope: str) -> bool:
    clean = scope.strip()
    if clean in AUTHORIZED_SCOPES_REGISTRY:
        AUTHORIZED_SCOPES_REGISTRY.remove(clean)
        return True
    return False

def clean_target_host(raw_target: str) -> str:
    """Extract clean hostname or IP without scheme, port, or URI path."""
    if not raw_target:
        return ""
    t = raw_target.strip()
    t = re.sub(r'^https?://', '', t, flags=re.IGNORECASE)
    t = t.split('/')[0]
    t = t.split(':')[0]
    return t.strip()

def validate_and_authorize_target(raw_target: str) -> Dict[str, Any]:
    """
    Validates syntax and verifies target scope is explicitly authorized.
    Returns validation dictionary with authorization verdict and scope classification.
    """
    if not raw_target or not raw_target.strip():
        return {
            "target": raw_target,
            "clean_host": "",
            "is_valid_format": False,
            "is_authorized": False,
            "scope_type": "Invalid",
            "authorization_reason": "Target address cannot be empty.",
            "suggested_action": "Specify an authorized IP address (e.g., 127.0.0.1 or 192.168.1.10) or domain."
        }

    clean_host = clean_target_host(raw_target)

    # Check for invalid characters or injection attempts
    if re.search(r'[;&|<>$`"\\]', raw_target):
        return {
            "target": raw_target,
            "clean_host": clean_host,
            "is_valid_format": False,
            "is_authorized": False,
            "scope_type": "Invalid",
            "authorization_reason": "Target contains prohibited characters or command metacharacters.",
            "suggested_action": "Provide a standard IP address or hostname without shell operators."
        }

    # 1. Check if IP address (IPv4 or IPv6)
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if ip_obj.is_loopback:
            return {
                "target": raw_target,
                "clean_host": clean_host,
                "is_valid_format": True,
                "is_authorized": True,
                "scope_type": "Loopback",
                "authorization_reason": "Loopback interface is authorized for local security auditing.",
                "suggested_action": None
            }
        if ip_obj.is_private:
            return {
                "target": raw_target,
                "clean_host": clean_host,
                "is_valid_format": True,
                "is_authorized": True,
                "scope_type": "RFC1918_Private",
                "authorization_reason": "Target belongs to authorized RFC1918 private network subnet.",
                "suggested_action": None
            }
        
        # Public IP address - check against dynamic registry
        is_explicit = clean_host in AUTHORIZED_SCOPES_REGISTRY
        return {
            "target": raw_target,
            "clean_host": clean_host,
            "is_valid_format": True,
            "is_authorized": is_explicit,
            "scope_type": "Public_IP",
            "authorization_reason": (
                "Public IP is explicitly authorized in active SOC scope list."
                if is_explicit else
                "Public IP requires explicit authorization before performing active network probes."
            ),
            "suggested_action": None if is_explicit else f"Authorize scope '{clean_host}' in Settings / Scope Manager if authorized."
        }
    except ValueError:
        pass

    # 2. Check if CIDR Network Subnet (e.g. 192.168.1.0/24)
    if '/' in raw_target:
        try:
            net_obj = ipaddress.ip_network(raw_target.strip(), strict=False)
            if net_obj.is_private or net_obj.is_loopback:
                return {
                    "target": raw_target,
                    "clean_host": str(net_obj.network_address),
                    "is_valid_format": True,
                    "is_authorized": True,
                    "scope_type": "RFC1918_Subnet",
                    "authorization_reason": f"Private subnet {net_obj} is authorized for ping sweeps and network defense.",
                    "suggested_action": None
                }
            is_explicit = str(net_obj) in AUTHORIZED_SCOPES_REGISTRY
            return {
                "target": raw_target,
                "clean_host": str(net_obj.network_address),
                "is_valid_format": True,
                "is_authorized": is_explicit,
                "scope_type": "Public_Subnet",
                "authorization_reason": "Public subnet sweep requires explicit authorization.",
                "suggested_action": None if is_explicit else f"Authorize CIDR range {net_obj} in Scope Manager."
            }
        except ValueError:
            pass

    # 3. Domain Name / Hostname check
    domain_regex = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    is_domain = bool(re.match(domain_regex, clean_host)) or clean_host in ["localhost", "local"]
    
    if is_domain:
        # Check against authorized domains or safe test sites
        clean_lower = clean_host.lower()
        is_safe_test_domain = any(clean_lower.endswith(safe) for safe in [
            "localhost", ".local", ".internal", ".test", "example.com", "httpbin.org", "scanme.nmap.org"
        ])
        is_whitelisted = is_safe_test_domain or any(
            clean_lower == auth.lower() or clean_lower.endswith(f".{auth.lower()}")
            for auth in AUTHORIZED_SCOPES_REGISTRY
        )

        return {
            "target": raw_target,
            "clean_host": clean_host,
            "is_valid_format": True,
            "is_authorized": is_whitelisted,
            "scope_type": "Authorized_Domain" if is_whitelisted else "External_Domain",
            "authorization_reason": (
                "Domain is within approved testing scope."
                if is_whitelisted else
                f"Domain '{clean_host}' is external and requires explicit authorization prior to scanning."
            ),
            "suggested_action": None if is_whitelisted else f"Add '{clean_host}' to authorized audit scope before executing inspection modules."
        }

    return {
        "target": raw_target,
        "clean_host": clean_host,
        "is_valid_format": False,
        "is_authorized": False,
        "scope_type": "Unknown_Format",
        "authorization_reason": f"Unable to parse '{raw_target}' as a valid IP, CIDR subnet, or fully-qualified domain.",
        "suggested_action": "Check syntax (e.g. '192.168.1.1' or 'https://example.com')."
    }

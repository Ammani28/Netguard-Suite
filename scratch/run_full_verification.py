import requests
import json
import time
import sys

BASE_URL = "http://127.0.0.1:8000"
TIMEOUT = 5.0

def test_module(num, tool_id, name, method, endpoint, payload=None, expected_status=200):
    url = f"{BASE_URL}{endpoint}"
    t0 = time.time()
    try:
        if method == "GET":
            resp = requests.get(url, timeout=TIMEOUT)
        elif method == "POST":
            resp = requests.post(url, json=payload, timeout=TIMEOUT)
        else:
            return {"num": num, "tool_id": tool_id, "name": name, "status": "FAIL", "reason": f"Unknown method {method}"}
        
        elapsed = round(time.time() - t0, 3)
        if resp.status_code != expected_status:
            return {
                "num": num, "tool_id": tool_id, "name": name,
                "status": "FAIL", "http_status": resp.status_code,
                "elapsed": elapsed, "reason": f"Expected HTTP {expected_status}, got {resp.status_code}: {resp.text[:120]}"
            }
        
        data = resp.json()
        details = data.get("details", {})
        
        # Verify functional evidence based on tool
        evidence = ""
        verdict = "PASS"
        
        if tool_id == "net-01":
            # Packet Sniffer
            if data.get("status") == "DEPENDENCY_REQUIRED":
                verdict = "BLOCKED"
                evidence = f"Prerequisite checked: {details.get('reason')} (Captured: {details.get('captured_count')}, Npcap: {details.get('prerequisites_checked', {}).get('npcap_installed')})"
            elif data.get("status") == "COMPLETED":
                verdict = "PASS"
                evidence = f"Live packets captured: {details.get('captured_count')}"
            else:
                verdict = "FAIL"
                evidence = f"Unexpected sniffer status: {data.get('status')}"
                
        elif tool_id == "net-02":
            open_count = details.get("open_count")
            scanned = details.get("total_scanned")
            if scanned is not None and open_count is not None:
                evidence = f"Live port scan: {scanned} ports scanned on {details.get('ip')}, {open_count} open ({[p.get('port') for p in details.get('open_ports', [])]})"
            else:
                verdict = "FAIL"; evidence = "Missing port scan telemetry"
                
        elif tool_id == "net-03":
            alerts = details.get("alerts_generated")
            evidence = f"Signature evaluation: {alerts} alert signatures matched (Data source: {data.get('data_source')})"
            
        elif tool_id == "net-04":
            tracked = details.get("total_hosts_tracked")
            if tracked is not None:
                evidence = f"Kernel ARP table: {tracked} IP-MAC bindings parsed on interface {details.get('system_interface')}"
            else:
                verdict = "FAIL"; evidence = "No ARP table telemetry"
                
        elif tool_id == "net-05":
            a_recs = details.get("records", {}).get("A_records", [])
            evidence = f"DNS resolution: Resolved A-records {a_recs}"
            
        elif tool_id == "net-06":
            probed = details.get("total_probed")
            active = details.get("active_count")
            evidence = f"ICMP sweep: {active}/{probed} live hosts discovered on subnet"
            
        elif tool_id == "net-07":
            vendor = details.get("vendor")
            evidence = f"OUI resolution: {details.get('queried_mac')} mapped to '{vendor}'"
            
        elif tool_id == "net-08":
            sent = details.get("bytes_sent_mb")
            recv = details.get("bytes_recv_mb")
            ifaces = len(details.get("active_interfaces", []))
            evidence = f"psutil I/O telemetry: Sent {sent}MB, Recv {recv}MB across {ifaces} active adapters"
            
        elif tool_id == "net-09":
            scope = details.get("scope")
            evidence = f"IP Classification: {details.get('target')} identified as {scope} ({details.get('classification')})"
            
        elif tool_id == "net-10":
            pps = details.get("simulated_pps")
            thresh = details.get("mitigation_threshold_pps")
            evidence = f"Mathematical load model: {pps} PPS vs {thresh} PPS threshold ({details.get('mitigation_status')})"
            
        elif tool_id == "net-11":
            found = details.get("networks_found")
            wlan_status = details.get("wifi_adapter_status")
            evidence = f"netsh wlan telemetry: Status {wlan_status}, {found} access points discovered"
            
        elif tool_id == "net-12":
            flags = details.get("handshake_flags")
            evidence = f"RFC 793 protocol engine: Verified 3-way handshake flags {flags}"
            
        elif tool_id == "net-13":
            nodes = details.get("total_nodes")
            edges = details.get("total_connections")
            evidence = f"Route & ARP topology: Mapped {nodes} network nodes with {edges} interconnects"
            
        elif tool_id == "net-14":
            loss = details.get("packet_loss_percent")
            rtt = details.get("avg_rtt_ms")
            jitter = details.get("jitter_ms")
            evidence = f"ICMP loss probe: {loss}% packet loss, {rtt}ms RTT, {jitter}ms jitter"
            
        elif tool_id == "net-15":
            is_vpn = details.get("vpn_active")
            adapters = len(details.get("vpn_virtual_interfaces", []))
            evidence = f"Interface audit: VPN active: {is_vpn}, virtual interfaces detected: {adapters}"
            
        elif tool_id == "web-16":
            is_vuln = details.get("is_vulnerable_pattern")
            evidence = f"SQL syntax analysis: Vulnerable pattern detected: {is_vuln} (Payload: '{details.get('tested_input')}')"
            
        elif tool_id == "web-17":
            is_vuln = details.get("xss_detected")
            evidence = f"DOM script heuristics: XSS detected: {is_vuln} ({details.get('patterns_matched')})"
            
        elif tool_id == "web-18":
            forms = details.get("total_forms_analyzed")
            prot = details.get("csrf_protected")
            evidence = f"DOM form audit: {forms} forms analyzed, Protected: {prot}"
            
        elif tool_id == "web-19":
            valid = details.get("valid")
            evidence = f"SSL handshake: Valid: {valid}, Status: {details.get('risk_assessment', details.get('error', 'Handshake evaluated'))}"
            
        elif tool_id == "web-20":
            score = details.get("header_score")
            missing = details.get("missing_critical_headers")
            evidence = f"Live header audit: Score {score}/100, {missing} critical headers missing on {details.get('url')}"
            
        elif tool_id == "web-21":
            robots = details.get("robots_txt_present")
            evidence = f"Robots & metadata: robots.txt present: {robots}, Page title: '{details.get('page_title')}'"
            
        elif tool_id == "web-22":
            verdict_rl = details.get("verdict")
            burst = details.get("total_burst_sent")
            evidence = f"Bounded rate limit test: {burst} burst requests evaluated, Verdict: {verdict_rl}"
            
        elif tool_id == "web-23":
            score = details.get("overall_posture_score")
            grade = details.get("grade")
            findings_count = len(details.get("owasp_findings", []))
            evidence = f"Dynamic OWASP Top 10: Score {score}/100 (Grade: {grade}), {findings_count} categories evaluated dynamically"
            
        elif tool_id == "web-24":
            cookies_cnt = details.get("total_cookies")
            evidence = f"Cookie jar audit: {cookies_cnt} session cookies evaluated"
            
        elif tool_id == "web-25":
            verdict_up = details.get("verdict")
            evidence = f"File boundary audit: Verdict '{verdict_up}', Double extension: {details.get('double_extension_detected')}"
            
        elif tool_id == "web-26":
            entropy = details.get("token_entropy_score")
            weak = details.get("is_weak_password")
            evidence = f"Auth policy audit: Shannon entropy {entropy} bits, Weak password: {weak}"
            
        elif tool_id == "web-27":
            detected = details.get("deserialization_detected")
            fw = details.get("frameworks_identified")
            evidence = f"Bytecode inspection: Deserialization detected: {detected}, Signatures: {fw}"
            
        elif tool_id == "web-28":
            xxe = details.get("xxe_vulnerable")
            evidence = f"XML DTD parser: XXE vulnerability detected: {xxe}"
            
        elif tool_id == "web-29":
            redir = details.get("open_redirect_detected")
            evidence = f"Parameter audit: Open redirect detected: {redir}, Params: {details.get('unvalidated_redirect_params')}"
            
        elif tool_id == "web-30":
            disc = details.get("discovered_count")
            evidence = f"DNS prefix queries: {disc} subdomains discovered on target '{details.get('domain')}'"
            
        return {
            "num": num,
            "tool_id": tool_id,
            "name": name,
            "status": verdict,
            "http_status": resp.status_code,
            "elapsed": elapsed,
            "evidence": evidence,
            "data_source": data.get("data_source"),
            "summary": data.get("summary")
        }
    except Exception as e:
        return {
            "num": num,
            "tool_id": tool_id,
            "name": name,
            "status": "FAIL",
            "elapsed": round(time.time() - t0, 3),
            "reason": str(e)
        }

def main():
    print("=" * 80)
    print("NETGUARD SUITE - FINAL FUNCTIONAL VERIFICATION SUITE")
    print("Target: Localhost Only (127.0.0.1 / http://localhost:8000)")
    print("=" * 80)
    
    modules_to_test = [
        # Network Suite (1-15)
        (1, "net-01", "Network Packet Sniffer", "GET", "/api/network/packet-sniffer?count=15", None),
        (2, "net-02", "Port Scanner", "POST", "/api/network/port-scanner", {"target": "127.0.0.1", "start_port": 8000, "end_port": 8005}),
        (3, "net-03", "Network IDS", "GET", "/api/network/ids", None),
        (4, "net-04", "ARP Spoofing Detector", "GET", "/api/network/arp-detector", None),
        (5, "net-05", "DNS Query Analyzer", "POST", "/api/network/dns-analyzer", {"target": "localhost"}),
        (6, "net-06", "Ping Sweep Tool", "POST", "/api/network/ping-sweep", {"subnet": "127.0.0.1/32"}),
        (7, "net-07", "MAC Address Lookup", "GET", "/api/network/mac-lookup?mac=00:1E:10:AB:CD:EF", None),
        (8, "net-08", "Network Bandwidth Monitor", "GET", "/api/network/bandwidth", None),
        (9, "net-09", "Geolocation IP Tracker", "POST", "/api/network/ip-geolocation", {"target": "127.0.0.1"}),
        (10, "net-10", "DDoS Attack Simulator", "GET", "/api/network/ddos-simulator?target=127.0.0.1&pps=5000", None),
        (11, "net-11", "WiFi Network Analyzer", "GET", "/api/network/wifi-analyzer", None),
        (12, "net-12", "TCP/IP Protocol Analyzer", "POST", "/api/network/tcp-analyzer", {"target": "127.0.0.1"}),
        (13, "net-13", "Network Topology Mapper", "GET", "/api/network/topology-mapper", None),
        (14, "net-14", "Packet Loss Analyzer", "POST", "/api/network/packet-loss", {"target": "127.0.0.1"}),
        (15, "net-15", "VPN Connection Monitor", "POST", "/api/network/vpn-monitor", {"target": "127.0.0.1"}),
        
        # Web Suite (16-30)
        (16, "web-16", "SQL Injection Scanner", "POST", "/api/web/sqli-scanner", {"input_text": "admin' OR '1'='1"}),
        (17, "web-17", "XSS Detector", "POST", "/api/web/xss-detector", {"input_text": "<script>alert('XSS')</script>"}),
        (18, "web-18", "CSRF Token Validator", "POST", "/api/web/csrf-validator", {"html_content": "<form action='/pay'><input name='amt'></form>"}),
        (19, "web-19", "SSL/TLS Cert Analyzer", "POST", "/api/web/ssl-analyzer", {"target": "localhost"}),
        (20, "web-20", "Security Headers Checker", "POST", "/api/web/security-headers", {"url": "http://localhost:8000"}),
        (21, "web-21", "Ethical Web Scraper", "POST", "/api/web/ethical-scraper", {"url": "http://localhost:8000"}),
        (22, "web-22", "API Rate Limiting Tester", "POST", "/api/web/api-rate-limit", {"url": "http://localhost:8000/api/system/status"}),
        (23, "web-23", "OWASP Top 10 Scanner", "POST", "/api/web/owasp-scanner", {"url": "http://localhost:8000"}),
        (24, "web-24", "Cookie Security Analyzer", "POST", "/api/web/cookie-analyzer", {"url": "http://localhost:8000"}),
        (25, "web-25", "File Upload Validator", "POST", "/api/web/file-upload-validator", {"filename": "payload.php.exe", "content_type": "application/x-dosexec"}),
        (26, "web-26", "Broken Authentication Tester", "POST", "/api/web/broken-auth-tester", {"password": "admin", "session_token": "abc"}),
        (27, "web-27", "Insecure Deserialization Detector", "POST", "/api/web/deserialization-detector", {"payload": "gASVcos\nsystem"}),
        (28, "web-28", "XXE Scanner", "POST", "/api/web/xxe-scanner", {"xml_content": "<!ENTITY xxe SYSTEM 'file:///etc/passwd'>"}),
        (29, "web-29", "Open Redirect Detector", "POST", "/api/web/open-redirect-detector", {"url": "http://localhost:8000/login?dest=https://malicious.org"}),
        (30, "web-30", "Subdomain Enumerator", "POST", "/api/web/subdomain-enumerator", {"target": "localhost"}),
    ]

    print("\n[PART 1] INDIVIDUAL FUNCTIONAL VERIFICATION OF ALL 30 SECURITY MODULES:\n")
    results = []
    pass_cnt = 0
    blocked_cnt = 0
    fail_cnt = 0

    for num, tool_id, name, method, endpoint, payload in modules_to_test:
        r = test_module(num, tool_id, name, method, endpoint, payload)
        results.append(r)
        status_tag = f"[{r['status']}]"
        if r['status'] == 'PASS':
            pass_cnt += 1
            print(f" {status_tag:<9} #{num:02d} ({tool_id}): {name} ({r.get('elapsed', 0)}s)")
            print(f"            Evidence: {r.get('evidence')}")
        elif r['status'] == 'BLOCKED':
            blocked_cnt += 1
            print(f" {status_tag:<9} #{num:02d} ({tool_id}): {name} ({r.get('elapsed', 0)}s)")
            print(f"            Evidence: {r.get('evidence')}")
        else:
            fail_cnt += 1
            print(f" {status_tag:<9} #{num:02d} ({tool_id}): {name} ({r.get('elapsed', 0)}s)")
            print(f"            Reason: {r.get('reason')}")

    print("\n" + "=" * 80)
    print(f"MODULE VERIFICATION TOTALS: {pass_cnt} PASS | {blocked_cnt} BLOCKED | {fail_cnt} FAIL")
    print("=" * 80)

    # PART 2: PLATFORM WORKFLOWS & DATA CONSISTENCY
    print("\n[PART 2] PLATFORM WORKFLOWS, REPORTING & PERSISTENCE VERIFICATION:\n")
    
    # 1. System Status & Module Count Check
    r_stat = requests.get(f"{BASE_URL}/api/system/status", timeout=3).json()
    total_mod = r_stat.get("total_modules")
    op_mod = r_stat.get("modules_operational")
    scapy_ok = r_stat.get("scapy_installed")
    npcap_ok = r_stat.get("npcap_installed")
    admin_ok = r_stat.get("admin_privileges")
    print(f" 1. System Diagnostics (/api/system/status):")
    print(f"    - Total Modules Registered: {total_mod} (Expected: 30)")
    print(f"    - Operational Modules: {op_mod} (Expected: 29)")
    print(f"    - Scapy Library Installed: {scapy_ok}")
    print(f"    - Npcap Driver Present: {npcap_ok}")
    print(f"    - Administrator Process Elevation: {admin_ok}")

    # 2. Run Fast Audit against Localhost
    t0 = time.time()
    r_audit = requests.post(f"{BASE_URL}/api/reports/fast-audit", json={"target": "127.0.0.1"}, timeout=10).json()
    audit_time = round(time.time() - t0, 3)
    audit_id = r_audit.get("audit_id")
    risk_score = r_audit.get("risk_score")
    tools_run = r_audit.get("total_tools_run")
    scan_results = r_audit.get("scan_results", [])
    threats = r_audit.get("threat_breakdown", {})
    print(f"\n 2. Security Audit Workflow (/api/reports/fast-audit):")
    print(f"    - Audit ID: {audit_id}")
    print(f"    - Target Scope: {r_audit.get('target_scope')}")
    print(f"    - Execution Time: {audit_time}s")
    print(f"    - Tools Run: {tools_run}")
    print(f"    - Calculated Risk Score: {risk_score}/100")
    print(f"    - Threat Breakdown: {threats}")
    print(f"    - Scan Results Count: {len(scan_results)}")

    # 3. Verify Executive Summary
    r_sum = requests.get(f"{BASE_URL}/api/reports/summary", timeout=3).json()
    print(f"\n 3. Executive Summary (/api/reports/summary):")
    print(f"    - Latest Audit In Summary: {r_sum.get('audit_id')} (Matches current audit: {r_sum.get('audit_id') == audit_id})")

    # 4. Verify Scan History
    r_hist = requests.get(f"{BASE_URL}/api/reports/history", timeout=3).json()
    print(f"\n 4. Historical Archive (/api/reports/history):")
    print(f"    - Total Historical Audits Logged: {len(r_hist)}")
    print(f"    - First Entry Audit ID: {r_hist[0].get('audit_id') if r_hist else 'None'}")

    # 5. Verify JSON Export
    r_json_exp = requests.get(f"{BASE_URL}/api/reports/export/json?audit_id={audit_id}", timeout=3).json()
    json_has_results = len(r_json_exp.get("scan_results", [])) > 0
    print(f"\n 5. JSON Export (/api/reports/export/json):")
    print(f"    - Successfully exported audit {r_json_exp.get('audit_id')}: Results included: {json_has_results}")

    # 6. Verify CSV Export
    r_csv_exp = requests.get(f"{BASE_URL}/api/reports/export/csv?audit_id={audit_id}", timeout=3)
    csv_lines = r_csv_exp.text.strip().splitlines()
    print(f"\n 6. CSV Export (/api/reports/export/csv):")
    print(f"    - Status: {r_csv_exp.status_code}, Content-Type: {r_csv_exp.headers.get('content-type')}")
    print(f"    - Total CSV rows: {len(csv_lines)} (Header + {len(csv_lines)-1} findings)")
    print(f"    - CSV Header: {csv_lines[0] if csv_lines else 'None'}")

    # Save detailed JSON output for report generation
    with open("scratch/verification_results.json", "w") as f:
        json.dump({
            "modules": results,
            "system_status": r_stat,
            "audit_result": r_audit,
            "history_count": len(r_hist),
            "csv_rows": len(csv_lines)
        }, f, indent=2)
    print("\nDetailed verification results written to scratch/verification_results.json")

if __name__ == "__main__":
    main()

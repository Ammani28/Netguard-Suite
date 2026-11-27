from fastapi import APIRouter, Response, HTTPException, Query
import asyncio
import time
import csv
import io
import random
from datetime import datetime
from typing import Dict, Any, List, Optional

from schemas import (
    ExecutiveReport, ModuleResultResponse, TargetRequest, AuditHistoryItem
)
from services.network_service import (
    run_port_scanner, analyze_dns_queries, get_ip_geolocation, analyze_packet_loss
)
from services.web_service import (
    check_http_security_headers, analyze_ssl_certificate, audit_cookie_security
)
from services.security_analyzer import calculate_owasp_top10_posture
from services.target_service import validate_and_authorize_target, clean_target_host

router = APIRouter(prefix="/api/reports", tags=["Executive Security Audit Reports"])

import json
import os

# Persistent Audit Store & History Tracking
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
os.makedirs(DATA_DIR, exist_ok=True)
AUDIT_FILE = os.path.join(DATA_DIR, "audit_history.json")

AUDIT_STORE: Dict[str, ExecutiveReport] = {}
AUDIT_HISTORY: List[ExecutiveReport] = []

def save_audits_to_disk():
    try:
        data = [r.model_dump() for r in AUDIT_HISTORY]
        with open(AUDIT_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"Warning: Failed to save audits to disk: {e}")

def load_audits_from_disk():
    global AUDIT_HISTORY, AUDIT_STORE
    if os.path.exists(AUDIT_FILE):
        try:
            with open(AUDIT_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    for item in data:
                        report = ExecutiveReport(**item)
                        AUDIT_STORE[report.audit_id] = report
                        AUDIT_HISTORY.append(report)
        except Exception as e:
            print(f"Warning: Failed to load audits from disk: {e}")

load_audits_from_disk()

def generate_baseline_report() -> ExecutiveReport:
    """Generates initial baseline security posture before any active scans."""
    now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    init_scan = ModuleResultResponse(
        tool_id="sys-01",
        tool_name="Perimeter Baseline Readiness Inspector",
        target="127.0.0.1",
        status="COMPLETED",
        timestamp=now_str,
        severity="Info",
        summary="NetGuard Security Operations Engine initialized. No active threats detected in initial baseline.",
        details={"engine_status": "ONLINE", "mode": "STANDBY"},
        recommendations=["Execute 'Run Security Audit' against an authorized IP or domain to generate live posture intelligence."],
        estimated_time_seconds=0.1,
        verification_status="Confirmed Finding"
    )
    return ExecutiveReport(
        audit_id="AUD-BASELINE-INIT",
        target_scope="127.0.0.1 (Baseline)",
        status="COMPLETED",
        start_time=now_str,
        end_time=now_str,
        generated_at=now_str,
        total_tools_run=1,
        modules_failed_count=0,
        module_statuses={"sys-01": "COMPLETED"},
        risk_score=100.0,
        scoring_explanation="Documented Algorithm: 100 base index with weighted severity penalties: Critical (-25), High (-15), Medium (-5), Low (-1), Info (0). Baseline has 0 deductions.",
        threat_breakdown={"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 1},
        scan_results=[init_scan],
        global_recommendations=[
            "System baseline is operational.",
            "Run a full security audit against an authorized host or web target."
        ],
        estimated_time_seconds=0.1,
        telemetry_logs=["[SYS_INIT] NetGuard Security Operations Platform initialized in baseline state."],
        is_simulated_telemetry=False
    )

# Pre-populate baseline if empty
if not AUDIT_HISTORY:
    BASELINE_REPORT = generate_baseline_report()
    AUDIT_STORE[BASELINE_REPORT.audit_id] = BASELINE_REPORT
    AUDIT_HISTORY.append(BASELINE_REPORT)
else:
    BASELINE_REPORT = AUDIT_HISTORY[0]


@router.post("/fast-audit", response_model=ExecutiveReport)
async def post_fast_audit(req: TargetRequest):
    """Executes a comprehensive concurrent multi-module audit against authorized target."""
    raw_target = req.target.strip() if req.target else ""
    if not raw_target:
        raise HTTPException(status_code=400, detail="Target IP or URL cannot be empty.")

    # Scope validation
    val = validate_and_authorize_target(raw_target)
    if not val["is_valid_format"]:
        raise HTTPException(status_code=400, detail=f"Invalid target format: {val['authorization_reason']}")

    start_time_ts = time.time()
    start_time_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    audit_id = f"AUD-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{random.randint(100, 999)}"

    clean_host = val["clean_host"]
    web_target = raw_target if raw_target.startswith("http") else f"https://{raw_target}"

    telemetry_logs = [
        f"[{datetime.utcnow().strftime('%H:%M:%S')}] [AUDIT_INIT] Starting Audit {audit_id} against target scope: {raw_target}",
        f"[{datetime.utcnow().strftime('%H:%M:%S')}] [SCOPE_VERIFIED] Target classification: {val['scope_type']} (Authorized: {val['is_authorized']})"
    ]

    scan_results: List[ModuleResultResponse] = []
    module_statuses: Dict[str, str] = {}
    failed_count = 0

    loop = asyncio.get_event_loop()

    # 1. Port Scanner Task
    async def task_port_scan():
        try:
            res = await asyncio.wait_for(run_port_scanner(clean_host, start_port=20, end_port=100), timeout=2.5)
            open_count = res.get("open_count", 0) if isinstance(res, dict) else 0
            open_ports = res.get("open_ports", []) if isinstance(res, dict) else []
            sev = "High" if open_count > 3 else ("Medium" if open_count > 0 else "Low")
            ports_summary = ", ".join([str(p.get("port")) for p in open_ports[:5]]) if open_ports else "None"
            return ModuleResultResponse(
                tool_id="net-02",
                tool_name="Port Scanner",
                target=clean_host,
                status="COMPLETED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity=sev,
                summary=f"Discovered {open_count} open TCP ports ({ports_summary}) on {clean_host}.",
                details=res if isinstance(res, dict) else {},
                recommendations=["Close unneeded listening ports and enforce firewall ingress rules."],
                estimated_time_seconds=0.8,
                verification_status="Confirmed Finding" if open_count > 0 else "Confirmed Finding",
                evidence=f"Active TCP handshake probe connected on {open_count} ports."
            )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="net-02",
                tool_name="Port Scanner",
                target=clean_host,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Port scan timed out or failed: {str(e)}",
                details={"error": str(e)},
                recommendations=["Verify network connectivity and target reachability."],
                estimated_time_seconds=0.5,
                verification_status="Scan Failure"
            )

    # 2. Security Headers Task
    async def task_headers():
        try:
            res = await loop.run_in_executor(None, check_http_security_headers, web_target)
            if isinstance(res, dict) and "security_headers" in res:
                missing = res.get("missing_critical_headers", 0)
                sev = "High" if missing >= 3 else ("Medium" if missing > 0 else "Low")
                return ModuleResultResponse(
                    tool_id="web-20",
                    tool_name="HTTP Security Headers Checker",
                    target=web_target,
                    status="COMPLETED",
                    timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    severity=sev,
                    summary=f"Header Security Score: {res.get('header_score')}/100 ({missing} missing critical headers).",
                    details=res,
                    recommendations=["Configure missing HSTS, CSP, and X-Frame-Options headers in reverse proxy."],
                    estimated_time_seconds=0.5,
                    verification_status="Confirmed Finding",
                    evidence=f"Audited HTTP response headers. Missing critical directives: {missing}."
                )
            else:
                return ModuleResultResponse(
                    tool_id="web-20",
                    tool_name="HTTP Security Headers Checker",
                    target=web_target,
                    status="FAILED",
                    timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    severity="Info",
                    summary=f"Could not retrieve HTTP headers from {web_target}: {res.get('error', 'Unreachable')}",
                    details=res if isinstance(res, dict) else {},
                    recommendations=["Verify web server is accessible over HTTP/HTTPS."],
                    estimated_time_seconds=0.4,
                    verification_status="Scan Failure"
                )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="web-20",
                tool_name="HTTP Security Headers Checker",
                target=web_target,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Header audit failed: {str(e)}",
                details={"error": str(e)},
                recommendations=["Check web server connectivity."],
                estimated_time_seconds=0.4,
                verification_status="Scan Failure"
            )

    # 3. SSL Certificate Task
    async def task_ssl():
        try:
            res = await loop.run_in_executor(None, analyze_ssl_certificate, clean_host)
            if isinstance(res, dict) and res.get("valid") is not None:
                is_valid = res.get("valid", False)
                days = res.get("days_until_expiration", 0)
                sev = "Low" if (is_valid and days > 30) else ("Medium" if is_valid else "Critical")
                return ModuleResultResponse(
                    tool_id="web-19",
                    tool_name="SSL/TLS Certificate Analyzer",
                    target=clean_host,
                    status="COMPLETED",
                    timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    severity=sev,
                    summary=f"SSL Audit for {clean_host}: {'Valid certificate (' + str(days) + ' days remaining)' if is_valid else 'SSL Certificate Invalid/Expired or unreachable'}",
                    details=res,
                    recommendations=["Renew SSL certificates 30 days prior to expiration and enforce TLS 1.3."],
                    estimated_time_seconds=0.4,
                    verification_status="Confirmed Finding",
                    evidence=f"TLS handshake evaluated. Protocol: {res.get('cipher_protocol', 'N/A')}, Cipher: {res.get('cipher_name', 'N/A')}."
                )
            else:
                return ModuleResultResponse(
                    tool_id="web-19",
                    tool_name="SSL/TLS Certificate Analyzer",
                    target=clean_host,
                    status="FAILED",
                    timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                    severity="Info",
                    summary=f"SSL handshake was not established: {res.get('error', 'No response')}",
                    details=res if isinstance(res, dict) else {},
                    recommendations=["Check port 443 connectivity or certificate configuration."],
                    estimated_time_seconds=0.3,
                    verification_status="Scan Failure"
                )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="web-19",
                tool_name="SSL/TLS Certificate Analyzer",
                target=clean_host,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"SSL analyzer error: {str(e)}",
                details={"error": str(e)},
                recommendations=["Check host reachability."],
                estimated_time_seconds=0.3,
                verification_status="Scan Failure"
            )

    # 4. DNS Query Analysis Task
    async def task_dns():
        try:
            res = await loop.run_in_executor(None, analyze_dns_queries, clean_host)
            anom = res.get("anomalies_detected", []) if isinstance(res, dict) else []
            return ModuleResultResponse(
                tool_id="net-05",
                tool_name="DNS Query Analyzer",
                target=clean_host,
                status="COMPLETED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Medium" if len(anom) > 0 else "Low",
                summary=f"Analyzed DNS records for {clean_host}. {len(anom)} anomalous patterns flagged.",
                details=res if isinstance(res, dict) else {},
                recommendations=["Enforce DNSSEC validation and monitor high-entropy domain queries."],
                estimated_time_seconds=0.3,
                verification_status="Confirmed Finding",
                evidence=f"Resolved A-records: {res.get('records', {}).get('A_records', ['N/A'])}."
            )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="net-05",
                tool_name="DNS Query Analyzer",
                target=clean_host,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"DNS query inspection failed: {str(e)}",
                details={"error": str(e)},
                recommendations=["Ensure system DNS resolvers are operational."],
                estimated_time_seconds=0.2,
                verification_status="Scan Failure"
            )

    # 5. Geolocation & ASN Task
    async def task_geo():
        try:
            res = await loop.run_in_executor(None, get_ip_geolocation, clean_host)
            return ModuleResultResponse(
                tool_id="net-09",
                tool_name="Geolocation IP Tracker",
                target=clean_host,
                status="COMPLETED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Target located in {res.get('city')}, {res.get('country')} ({res.get('org')}).",
                details=res if isinstance(res, dict) else {},
                recommendations=["Ensure administration interfaces are restricted to authorized geographic CIDR blocks."],
                estimated_time_seconds=0.3,
                verification_status="Confirmed Finding"
            )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="net-09",
                tool_name="Geolocation IP Tracker",
                target=clean_host,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Geolocation query error: {str(e)}",
                details={"error": str(e)},
                recommendations=["Verify network access to geolocation API."],
                estimated_time_seconds=0.2,
                verification_status="Scan Failure"
            )

    # 6. Packet Loss & RTT Quality Task
    async def task_packet_loss():
        try:
            res = await loop.run_in_executor(None, analyze_packet_loss, clean_host)
            loss = res.get("packet_loss_percent", 0.0) if isinstance(res, dict) else 0.0
            sev = "Medium" if loss > 20 else ("Low" if loss > 0 else "Info")
            return ModuleResultResponse(
                tool_id="net-14",
                tool_name="Packet Loss Analyzer",
                target=clean_host,
                status="COMPLETED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity=sev,
                summary=f"Target {clean_host}: Packet Loss {loss}%, Avg RTT {res.get('avg_rtt_ms')}ms.",
                details=res if isinstance(res, dict) else {},
                recommendations=["Inspect network gateway interface and cabling for physical degradation."],
                estimated_time_seconds=0.4,
                verification_status="Confirmed Finding"
            )
        except Exception as e:
            return ModuleResultResponse(
                tool_id="net-14",
                tool_name="Packet Loss Analyzer",
                target=clean_host,
                status="FAILED",
                timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                severity="Info",
                summary=f"Packet loss check failed: {str(e)}",
                details={"error": str(e)},
                recommendations=["Check network interface reachability."],
                estimated_time_seconds=0.2,
                verification_status="Scan Failure"
            )

    # Execute all audit modules concurrently
    results = await asyncio.gather(
        task_port_scan(),
        task_headers(),
        task_ssl(),
        task_dns(),
        task_geo(),
        task_packet_loss()
    )

    for r in results:
        scan_results.append(r)
        module_statuses[r.tool_id] = r.status
        if r.status == "FAILED":
            failed_count += 1
            telemetry_logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] [MODULE_FAIL] {r.tool_name} ({r.tool_id}): {r.summary}")
        else:
            telemetry_logs.append(f"[{datetime.utcnow().strftime('%H:%M:%S')}] [MODULE_DONE] {r.tool_name} ({r.tool_id}) -> {r.severity}")

    # Accurate Documented Weighted Risk Index Algorithm:
    # Base: 100.0
    # Penalty: Critical = 25, High = 15, Medium = 5, Low = 1, Info = 0
    threat_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for res in scan_results:
        sev = res.severity.capitalize() if res.severity else "Info"
        if sev in threat_counts:
            threat_counts[sev] += 1
        else:
            threat_counts["Info"] += 1

    penalty = (threat_counts["Critical"] * 25) + (threat_counts["High"] * 15) + (threat_counts["Medium"] * 5) + (threat_counts["Low"] * 1)
    calculated_risk_score = max(0.0, min(100.0, round(100.0 - penalty, 1)))

    elapsed = round(time.time() - start_time_ts, 2)
    end_time_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    audit_status = "COMPLETED" if failed_count == 0 else ("PARTIAL" if failed_count < len(scan_results) else "FAILED")

    global_recs = []
    if threat_counts["Critical"] > 0:
        global_recs.append("CRITICAL: Immediate action required. Remediate invalid/expired certificates and critical vulnerabilities.")
    if threat_counts["High"] > 0:
        global_recs.append("HIGH: Enforce strict ingress firewall rules and configure missing critical HTTP security headers.")
    if threat_counts["Medium"] > 0:
        global_recs.append("MEDIUM: Review open service ports and enable DNSSEC / TLS 1.3 across perimeter endpoints.")
    global_recs.append(f"Audit completed in {elapsed}s for target '{raw_target}'. Maintain continuous monitoring.")

    report = ExecutiveReport(
        audit_id=audit_id,
        target_scope=raw_target,
        status=audit_status,
        start_time=start_time_str,
        end_time=end_time_str,
        generated_at=end_time_str,
        total_tools_run=len(scan_results),
        modules_failed_count=failed_count,
        module_statuses=module_statuses,
        risk_score=calculated_risk_score,
        scoring_explanation="Documented Algorithm: 100 base index with weighted severity penalties: Critical (-25), High (-15), Medium (-5), Low (-1), Info (0).",
        threat_breakdown=threat_counts,
        scan_results=scan_results,
        global_recommendations=global_recs,
        estimated_time_seconds=elapsed,
        telemetry_logs=telemetry_logs,
        is_simulated_telemetry=False
    )

    # Persist in memory store and history
    AUDIT_STORE[audit_id] = report
    AUDIT_HISTORY.insert(0, report)
    save_audits_to_disk()

    return report

@router.get("/summary", response_model=ExecutiveReport)
def get_executive_summary():
    """Returns latest completed audit report from persistent store, or baseline."""
    if AUDIT_HISTORY:
        return AUDIT_HISTORY[0]
    return BASELINE_REPORT

@router.get("/history", response_model=List[AuditHistoryItem])
def get_audit_history():
    """Returns chronological list of all executed audits."""
    return [
        AuditHistoryItem(
            audit_id=r.audit_id,
            target_scope=r.target_scope,
            status=r.status,
            generated_at=r.generated_at,
            risk_score=r.risk_score,
            threat_breakdown=r.threat_breakdown,
            total_tools_run=r.total_tools_run,
            modules_failed_count=r.modules_failed_count
        )
        for r in AUDIT_HISTORY
    ]

@router.get("/audit/{audit_id}", response_model=ExecutiveReport)
def get_audit_by_id(audit_id: str):
    """Retrieves specific historical audit report by unique Audit ID."""
    if audit_id not in AUDIT_STORE:
        raise HTTPException(status_code=404, detail=f"Audit report '{audit_id}' not found.")
    return AUDIT_STORE[audit_id]

@router.get("/export/json")
def export_json_report(audit_id: Optional[str] = Query(None)):
    """Exports full security assessment in JSON format with actual scan data."""
    if audit_id and audit_id in AUDIT_STORE:
        data = AUDIT_STORE[audit_id].model_dump()
    elif AUDIT_HISTORY:
        data = AUDIT_HISTORY[0].model_dump()
    else:
        data = BASELINE_REPORT.model_dump()
    return data

@router.get("/export/csv")
def export_csv_report(audit_id: Optional[str] = Query(None)):
    """Exports all audit findings into a downloadable CSV report."""
    target_report = None
    if audit_id and audit_id in AUDIT_STORE:
        target_report = AUDIT_STORE[audit_id]
    elif AUDIT_HISTORY:
        target_report = AUDIT_HISTORY[0]
    else:
        target_report = BASELINE_REPORT

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Audit ID", "Target Scope", "Tool ID", "Tool Name", "Severity",
        "Verification Status", "Summary", "Recommendation", "Timestamp"
    ])

    for res in target_report.scan_results:
        rec = res.recommendations[0] if res.recommendations else "N/A"
        writer.writerow([
            target_report.audit_id,
            res.target,
            res.tool_id,
            res.tool_name,
            res.severity,
            res.verification_status,
            res.summary,
            rec,
            res.timestamp
        ])

    csv_data = output.getvalue()
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=NetGuard_Audit_{target_report.audit_id}.csv"}
    )

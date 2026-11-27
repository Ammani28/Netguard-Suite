from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

# --- Base Requests ---
class TargetRequest(BaseModel):
    target: str = Field(..., example="127.0.0.1", description="Target IP or Domain")

class PortScanRequest(BaseModel):
    target: str = Field(..., example="127.0.0.1")
    start_port: int = Field(1, ge=1, le=65535)
    end_port: int = Field(1024, ge=1, le=65535)
    threads: int = Field(20, ge=1, le=100)

class PingSweepRequest(BaseModel):
    subnet: str = Field(..., example="192.168.1.0/24")

class UrlAuditRequest(BaseModel):
    url: str = Field(..., example="https://example.com")

class InputAuditRequest(BaseModel):
    input_text: str = Field(..., example="admin' OR '1'='1")

class FileAuditRequest(BaseModel):
    filename: str = Field(..., example="document.pdf.exe")
    content_type: str = Field(..., example="application/x-msdownload")

class CsrfRequest(BaseModel):
    html_content: str = Field(..., example="<form action='/login'></form>")

class DeserializationRequest(BaseModel):
    payload: str = Field(..., example="gASVcos")

class XxeRequest(BaseModel):
    xml_content: str = Field(..., example="<!ENTITY xxe SYSTEM 'file:///etc/passwd'>")

class TargetValidationRequest(BaseModel):
    target: str = Field(..., example="192.168.1.10", description="IP, hostname, CIDR, or URL to validate")

class TargetValidationResponse(BaseModel):
    target: str
    clean_host: str
    is_valid_format: bool
    is_authorized: bool
    scope_type: str  # Loopback, RFC1918_Private, Whitelisted_Domain, Public_Restricted, Invalid
    authorization_reason: str
    suggested_action: Optional[str] = None

class AuthorizedScopeRequest(BaseModel):
    scope: str = Field(..., example="192.168.1.0/24", description="IP, subnet or domain to authorize")
    label: Optional[str] = "Authorized Audit Scope"

# --- Generic Response ---
class ModuleResultResponse(BaseModel):
    tool_id: str
    tool_name: str
    target: str
    status: str  # READY, RUNNING, COMPLETED, FAILED, SKIPPED
    timestamp: str
    severity: str  # Critical, High, Medium, Low, Info
    summary: str
    details: Dict[str, Any]
    recommendations: List[str]
    estimated_time_seconds: float = Field(1.2, description="Estimated execution duration in seconds")
    verification_status: str = Field("Confirmed Finding", description="Confirmed Finding, Potential Issue, Inconclusive Result, Scan Failure")
    evidence: Optional[str] = None
    data_source: str = Field("LIVE", description="LIVE, STATIC_ANALYSIS, OS_TELEMETRY, UNAVAILABLE, SIMULATED_DEMO")
    confidence: str = Field("HIGH", description="HIGH, MEDIUM, LOW")

# --- Global Executive Summary Schema ---
class ExecutiveReport(BaseModel):
    audit_id: str = Field(default="AUD-INIT-001", description="Unique identifier for audit session")
    target_scope: str = Field(default="127.0.0.1", description="Target scope analyzed")
    status: str = Field(default="COMPLETED", description="COMPLETED, PARTIAL, FAILED")
    start_time: str = Field(default="", description="Audit initiation timestamp")
    end_time: str = Field(default="", description="Audit completion timestamp")
    generated_at: str
    total_tools_run: int
    modules_failed_count: int = 0
    module_statuses: Dict[str, str] = Field(default_factory=dict, description="Status per module ID")
    risk_score: float
    scoring_explanation: str = Field(
        default="Score derived from 100 base index with weighted severity penalties: Critical (-25), High (-15), Medium (-5), Low (-1).",
        description="Clear documentation of the risk calculation algorithm"
    )
    threat_breakdown: Dict[str, int]
    scan_results: List[ModuleResultResponse]
    global_recommendations: List[str]
    estimated_time_seconds: float = Field(1.5, description="Actual or estimated audit duration in seconds")
    telemetry_logs: List[str] = Field(default_factory=list, description="Consolidated telemetry logs from the audit")
    is_simulated_telemetry: bool = Field(default=False, description="Flag explicitly declaring if any telemetry is simulated")

class AuditHistoryItem(BaseModel):
    audit_id: str
    target_scope: str
    status: str
    generated_at: str
    risk_score: float
    threat_breakdown: Dict[str, int]
    total_tools_run: int
    modules_failed_count: int

class ModuleRegistryItem(BaseModel):
    id: str
    name: str
    category: str  # Network Defense, Web Security
    purpose: str
    operational_status: str  # OPERATIONAL, SIMULATION_FALLBACK, DEPENDENCY_MISSING
    data_origin: str  # Live Socket / Network API vs Synthetic Simulation
    dependencies: List[str]

class SystemStatusResponse(BaseModel):
    status: str
    system_title: str
    version: str
    server_time: str
    uptime_seconds: float
    python_version: str
    scapy_installed: bool
    npcap_installed: bool = False
    admin_privileges: bool = False
    live_network_active: bool
    authorized_scopes: List[str]
    total_modules: int
    modules_operational: int

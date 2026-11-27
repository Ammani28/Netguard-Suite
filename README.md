# NetGuard Suite — Unified Cybersecurity Operations & Web Security Platform

NetGuard Suite is a full-stack, enterprise-grade cybersecurity operations center (SOC) and vulnerability inspection suite. It couples a high-performance **Python FastAPI** backend with a dynamic, reactive **React 18 / Vite / Tailwind CSS** frontend.

The platform provides real-time network telemetry, active security scanning, ethical web inspection, and executive reporting across 30 dedicated security modules.

---

## 🏛️ System Architecture

```mermaid
graph TD
    UI[React Frontend / Vite + Tailwind] -->|HTTP REST APIs| API[FastAPI Backend - Port 8000]
    UI -->|WebSocket /ws/telemetry| WS[Real-Time OS Telemetry Stream]
    API --> NET[Network Suite Modules 1-15]
    API --> WEB[Web Inspector Modules 16-30]
    API --> REP[Executive Audit & Scoring Engine]
    API --> SCOPE[Target Scope & Authorization Guard]
```

### 1. Backend (`/backend`)
* **Framework:** FastAPI with Uvicorn ASGI server
* **Data Validation:** Pydantic v2 schemas (`schemas.py`)
* **Live Telemetry:** Asynchronous WebSocket streaming real Windows/OS network socket metrics and bandwidth rates via `psutil`
* **Security Controls:** Target Authorization Engine (`target_service.py`) enforcing RFC 1918 / Loopback boundary checks and prohibiting unconsented remote scans
* **Reporting:** Risk scoring algorithm, threat breakdown, historical audit persistence (`audit_history.json`), and JSON/CSV executive export

### 2. Frontend (`/frontend`)
* **Framework:** React 18 with Vite build tooling
* **Styling:** Tailwind CSS with responsive dark cyber-ops aesthetics
* **Visualizations:** Recharts for real-time throughput metrics and risk distribution charts
* **State Management:** Reactive hooks managing live WebSockets, audit queues, module statuses, and real-time execution terminals

---

## 📁 Repository Structure

```text
NETGUARD/
├── README.md                           # Master project documentation & review guide
├── backend/
│   ├── config.py                       # Global configuration, port signatures, OWASP maps
│   ├── main.py                         # FastAPI application entrypoint & WebSocket handler
│   ├── requirements.txt                # Python runtime dependencies
│   ├── schemas.py                      # Pydantic request/response models & audit schemas
│   ├── data/
│   │   └── audit_history.json          # Persistent audit history records
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── network_router.py           # Network Suite API routes (Tools 01–15)
│   │   ├── web_router.py               # Web Inspector API routes (Tools 16–30)
│   │   ├── report_router.py            # Audit lifecycle, scoring & export endpoints
│   │   └── system_router.py            # Health diagnostics & module readiness
│   └── services/
│       ├── network_service.py          # Port scanner, ping sweep, DNS, traceroute, WiFi
│       ├── security_analyzer.py        # OWASP Top 10, CSRF, XXE, deserialization, auth tests
│       ├── simulation_service.py       # Fallback mock telemetry generator
│       ├── target_service.py           # Scope validation, authorization & sanitization
│       └── web_service.py              # HTTP security headers, SSL/TLS, ethical scraper
└── frontend/
    ├── index.html                      # HTML template
    ├── package.json                    # Node dependencies and scripts
    ├── package-lock.json               # Deterministic dependency lockfile
    ├── postcss.config.js               # PostCSS configuration
    ├── tailwind.config.js              # Tailwind design tokens and theme extensions
    ├── vite.config.js                  # Vite configuration & backend reverse proxy
    └── src/
        ├── App.jsx                     # Master state controller, layout & WebSocket subscriber
        ├── index.css                   # Global styles & custom scrollbars
        ├── main.jsx                    # React DOM entry point
        ├── components/
        │   ├── AlertsModal.jsx         # Critical alert dialog
        │   ├── EtaProgressIndicator.jsx# Execution duration & progress indicator
        │   ├── Header.jsx              # Status bar, target scope selector & audit action
        │   ├── SeverityBadge.jsx       # Severity tag badge (Critical/High/Med/Low/Info)
        │   ├── Sidebar.jsx             # Navigation sidebar
        │   ├── StatCard.jsx            # KPI metric cards
        │   └── TerminalConsole.jsx     # Live console log viewer
        ├── services/
        │   └── api.js                  # Axios client for backend endpoints
        └── views/
            ├── DashboardOverview.jsx   # SOC Overview, posture gauges & telemetry charts
            ├── FindingsView.jsx        # Vulnerability findings registry
            ├── NetworkSuiteView.jsx    # Network operations (15 modules)
            ├── ReportView.jsx          # Executive report generator & export
            ├── ScanHistoryView.jsx     # Audit timeline & historical reviews
            ├── SettingsView.jsx        # Target scopes & authorized CIDR manager
            └── WebInspectorView.jsx    # Application security tools (15 modules)
```

---

## 🛠️ Security Modules Breakdown (30 Modules)

### Network Suite (`/api/network`)
| ID | Module Name | Method | Functionality |
| :--- | :--- | :--- | :--- |
| `net-01` | Packet Sniffer | POST | Captures live interface packets (requires Npcap/WinPcap) |
| `net-02` | Port Scanner | POST | Multi-threaded TCP port probe across common service ports |
| `net-03` | Ping Sweep | POST | ICMP/ARP host discovery sweep across target subnets |
| `net-04` | DNS Lookup & Spoof Check | POST | Comprehensive DNS record querying & DNS cache hygiene |
| `net-05` | IP Geolocation | POST | Public IP geo-intelligence & ASN identification |
| `net-06` | Network Bandwidth Monitor | GET | Real-time byte rates & network interface throughput |
| `net-07` | ARP Cache Inspector | GET | Identifies duplicate MAC addresses & ARP poisoning threats |
| `net-08` | Traceroute Visualizer | POST | Hop-by-hop latency and route path mapping |
| `net-09` | Active Connections Auditor | GET | Lists open local OS sockets, PIDs, and listening states |
| `net-10` | WiFi Security Inspector | GET | Evaluates local wireless SSIDs, BSSIDs, and ciphers (WPA/WPA2/Open) |
| `net-11` | MAC OUI Vendor Resolver | POST | Matches hardware MAC addresses against OUI manufacturer databases |
| `net-12` | Network Device Fingerprinter | POST | OS and device identification via banner & TTL inspection |
| `net-13` | Subnet Calculator | POST | CIDR subnet calculations, usable hosts, and broadcast addresses |
| `net-14` | Packet Loss Analyzer | POST | Statistical packet delivery and jitter verification |
| `net-15` | Rogue DHCP / Gateway Detector | GET | Validates default network gateway integrity |

### Web Inspector Suite (`/api/web`)
| ID | Module Name | Method | Functionality |
| :--- | :--- | :--- | :--- |
| `web-16` | HTTP Security Headers | POST | Audits HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| `web-17` | SSL / TLS Certificate Analyzer | POST | Inspects certificate expiration, issuer, SANs, and key strength |
| `web-18` | SQL Injection Heuristic Tester | POST | Identifies dangerous SQLi inputs and unfiltered special tokens |
| `web-19` | XSS Filter Inspector | POST | Tests for unescaped script tags and reflected DOM input vectors |
| `web-20` | CSRF Token Validator | POST | Checks form HTML for anti-forgery synchronizer tokens |
| `web-21` | Subdomain Enumerator | POST | Discovers valid hostnames via DNS brute-force queries |
| `web-22` | Ethical Web Scraper & Recon | POST | Safely inspects meta tags, title, external scripts, and links |
| `web-23` | Cookie Security Analyzer | POST | Verifies `HttpOnly`, `Secure`, and `SameSite` flags |
| `web-24` | Open Redirect Detector | POST | Finds unvalidated URL redirection parameters |
| `web-25` | File Upload Vulnerability Auditor | POST | Identifies executable extensions, double extensions & MIME mismatches |
| `web-26` | Broken Authentication Tester | POST | Analyzes session token Shannon entropy and dictionary password policies |
| `web-27` | Insecure Deserialization Checker | POST | Flags unsafe serialized signatures (Python Pickle, Java 0xACED, PHP, YAML) |
| `web-28` | XML External Entity (XXE) Tester | POST | Scans XML payloads for malicious external DTD entities |
| `web-29` | OWASP Top 10 Posture Auditor | POST | Aggregates risk posture across OWASP 2021 categories |
| `web-30` | API Rate Limit Assessor | POST | Assesses endpoint resilience against rapid burst requests |

---

## 🚀 Quickstart & Installation

### Prerequisites
* **Python**: 3.10 or higher
* **Node.js**: 18.x or higher
* **npm**: 9.x or higher

### 1. Backend Setup
```bash
cd backend

# Create virtual environment (optional but recommended)
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start backend server
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```
* Backend API documentation will be accessible at: `http://localhost:8000/docs`
* Telemetry WebSocket endpoint: `ws://localhost:8000/ws/telemetry`

### 2. Frontend Setup
```bash
cd frontend

# Install npm dependencies
npm install

# Start Vite development server
npm run dev
```
* Frontend interface will be accessible at: `http://localhost:5173`

---

## 🔒 Security Scope & Authorization Architecture

To adhere to strict ethical cybersecurity practices, NetGuard Suite incorporates an **Authorization Guard**:
1. **Default Allowed Scope:** Local loopback (`127.0.0.1`, `localhost`) and RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
2. **Explicit Consent Required:** Unsanctioned public domain auditing is blocked unless the domain or CIDR is explicitly registered in the authorized scope manager (`/api/system/authorized-scopes`).
3. **Safe Execution:** Live scanners default to timeout-bounded, non-destructive queries with fallback mock analysis when elevated network interface privileges (such as raw socket capture) are not present.

---

## 📋 Code Review Focus Areas

When reviewing this codebase, consider evaluating:
1. **Architecture & Modularity:** Clean separation of concerns between API routing, data modeling, business service layers, and frontend state.
2. **Security & Defensive Coding:** Input validation via Pydantic, error handling in raw socket/networking routines, and safe defaults for subprocess calls.
3. **Concurrency & Real-Time Performance:** Asynchronous handling in FastAPI, non-blocking telemetry WebSocket streaming, and responsive React UI state updates.
4. **Resilience & Graceful Degradation:** Behavior of networking tools when raw socket privileges or external network connectivity are unavailable.

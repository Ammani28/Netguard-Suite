import axios from 'axios';

const API_BASE = '/api';

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json'
  }
});

// System Diagnostics & Scope Authorization APIs
export const fetchSystemStatus = () => api.get('/system/status');
export const fetchSystemModules = () => api.get('/system/modules');
export const validateTarget = (target) => api.post('/system/validate-target', { target });
export const fetchAuthorizedScopes = () => api.get('/system/authorized-scopes');
export const addAuthorizedScope = (scope, label = 'Authorized Scope') => api.post('/system/authorized-scopes', { scope, label });
export const removeAuthorizedScope = (scope) => api.delete(`/system/authorized-scopes?scope=${encodeURIComponent(scope)}`);

// Network Suite APIs (Modules 1-15)
export const fetchPacketSniffer = (count = 15) => api.get(`/network/packet-sniffer?count=${count}`);
export const runPortScan = (target, start_port = 1, end_port = 1024) => api.post('/network/port-scanner', { target, start_port, end_port });
export const fetchIDSAlerts = () => api.get('/network/ids');
export const fetchARPDetection = () => api.get('/network/arp-detector');
export const runDNSAnalysis = (target) => api.post('/network/dns-analyzer', { target });
export const runPingSweep = (subnet) => api.post('/network/ping-sweep', { subnet });
export const lookupMACVendor = (mac) => api.get(`/network/mac-lookup?mac=${encodeURIComponent(mac)}`);
export const fetchBandwidthStats = () => api.get('/network/bandwidth');
export const fetchIPGeolocation = (target) => api.post('/network/ip-geolocation', { target });
export const runDDoSStream = (target, pps = 5000) => api.get(`/network/ddos-simulator?target=${encodeURIComponent(target)}&pps=${pps}`);
export const fetchWiFiAnalyzer = () => api.get('/network/wifi-analyzer');
export const runTCPProtocolAnalysis = (target) => api.post('/network/tcp-analyzer', { target });
export const fetchTopologyMap = () => api.get('/network/topology-mapper');
export const runPacketLossAnalysis = (target) => api.post('/network/packet-loss', { target });
export const auditVPNConnection = (target) => api.post('/network/vpn-monitor', { target });

// Web Inspector APIs (Modules 16-30)
export const runSQLiScanner = (input_text) => api.post('/web/sqli-scanner', { input_text });
export const runXSSDetector = (input_text) => api.post('/web/xss-detector', { input_text });
export const runCSRFValidator = (html_content) => api.post('/web/csrf-validator', { html_content });
export const analyzeSSL = (target) => api.post('/web/ssl-analyzer', { target });
export const checkSecurityHeaders = (url) => api.post('/web/security-headers', { url });
export const runEthicalScraper = (url) => api.post('/web/ethical-scraper', { url });
export const testAPIRateLimit = (url) => api.post('/web/api-rate-limit', { url });
export const runOWASPScanner = (url) => api.post('/web/owasp-scanner', { url });
export const analyzeCookies = (url) => api.post('/web/cookie-analyzer', { url });
export const validateFileUpload = (filename, content_type) => api.post('/web/file-upload-validator', { filename, content_type });
export const testBrokenAuth = (auth_data) => api.post('/web/broken-auth-tester', auth_data);
export const detectDeserialization = (payload) => api.post('/web/deserialization-detector', { payload });
export const runXXEScanner = (xml_content) => api.post('/web/xxe-scanner', { xml_content });
export const detectOpenRedirect = (url) => api.post('/web/open-redirect-detector', { url });
export const enumerateSubdomains = (target) => api.post('/web/subdomain-enumerator', { target });

// Executive Report & Audit Lifecycle APIs
export const runFastAudit = (target) => api.post('/reports/fast-audit', { target });
export const fetchExecutiveSummary = () => api.get('/reports/summary');
export const fetchAuditHistory = () => api.get('/reports/history');
export const fetchAuditById = (audit_id) => api.get(`/reports/audit/${encodeURIComponent(audit_id)}`);
export const exportReportJSON = (audit_id) => api.get(audit_id ? `/reports/export/json?audit_id=${encodeURIComponent(audit_id)}` : '/reports/export/json');
export const exportReportCSV = (audit_id) => api.get(audit_id ? `/reports/export/csv?audit_id=${encodeURIComponent(audit_id)}` : '/reports/export/csv', { responseType: 'blob' });

export default api;

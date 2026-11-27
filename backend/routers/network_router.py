from fastapi import APIRouter, HTTPException, Query
from typing import Dict, Any, Optional
from datetime import datetime

from schemas import TargetRequest, PortScanRequest, PingSweepRequest, ModuleResultResponse
from services.network_service import (
    run_port_scanner, run_ping_sweep, analyze_dns_queries, lookup_mac_vendor,
    get_ip_geolocation, monitor_network_bandwidth, analyze_packet_loss, audit_vpn_leak,
    detect_arp_spoofing, analyze_wifi_networks, generate_network_topology,
    capture_live_packets, check_packet_capture_prerequisites
)
from services.simulation_service import (
    run_ids_simulation, simulate_ddos_attack, analyze_tcp_ip_protocol
)

router = APIRouter(prefix="/api/network", tags=["Network Defense Suite (Modules 1-15)"])

# Module 1: Network Packet Sniffer
@router.get("/packet-sniffer")
def get_packet_sniffer(count: int = Query(15, ge=1, le=50)) -> ModuleResultResponse:
    res = capture_live_packets(count=count)
    is_live = res.get("status") == "COMPLETED"
    captured_count = res.get("captured_count", 0)

    if is_live:
        summary_msg = f"Live promiscuous packet capture active via Scapy. Captured {captured_count} real packets."
        v_status = "Confirmed Finding"
    else:
        summary_msg = "Packet Sniffing Offline: Windows Layer 2/3 packet capture requires Npcap NDIS driver or Administrator privileges. Zero synthetic frames generated."
        v_status = "Scan Failure"

    return ModuleResultResponse(
        tool_id="net-01",
        tool_name="Network Packet Sniffer",
        target="All Local Interfaces",
        status="COMPLETED" if is_live else "DEPENDENCY_REQUIRED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=summary_msg,
        details=res,
        recommendations=res.get("remediation", ["Install Npcap driver from https://npcap.com to enable promiscuous packet capture."]),
        data_source=res.get("data_source", "OS_TELEMETRY"),
        confidence=res.get("confidence", "HIGH"),
        verification_status=v_status
    )

# Module 2: Port Scanner
@router.post("/port-scanner")
async def post_port_scanner(req: PortScanRequest) -> ModuleResultResponse:
    res = await run_port_scanner(req.target, req.start_port, req.end_port)
    open_count = res.get("open_count", 0)
    closed_count = res.get("closed_count", 0)
    filtered_count = res.get("filtered_count", 0)
    sev = "High" if open_count > 5 else ("Medium" if open_count > 0 else "Low")
    return ModuleResultResponse(
        tool_id="net-02",
        tool_name="Port Scanner",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity=sev,
        summary=f"Scanned {res.get('total_scanned')} ports on {res.get('ip')}: {open_count} OPEN, {closed_count} CLOSED, {filtered_count} FILTERED.",
        details=res,
        recommendations=["Close unnecessary open listening ports and enforce firewall ingress rules."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if open_count > 0 else "Scan Failure" if "error" in res else "Inconclusive Result"
    )

# Module 3: Network Intrusion Detection System (IDS)
@router.get("/ids")
def get_ids_alerts() -> ModuleResultResponse:
    res = run_ids_simulation()
    return ModuleResultResponse(
        tool_id="net-03",
        tool_name="Network Intrusion Detection System (IDS)",
        target="Network Perimeter",
        status="MONITORING",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High",
        summary=f"[SIMULATED_DEMO] Matched {res.get('alerts_generated')} security signatures against local detection database.",
        details=res,
        recommendations=["Deploy Snort/Suricata sensor agent with live TAP interface for production intrusion detection."],
        data_source="SIMULATED_DEMO",
        confidence="MEDIUM",
        verification_status="Potential Issue"
    )

# Module 4: ARP Spoofing Detector
@router.get("/arp-detector")
def get_arp_detector() -> ModuleResultResponse:
    res = detect_arp_spoofing()
    anom = res.get("arp_anomalies", [])
    total = res.get("total_hosts_tracked", 0)
    iface = res.get("system_interface", "Primary")
    return ModuleResultResponse(
        tool_id="net-04",
        tool_name="ARP Spoofing Detector",
        target=f"Local LAN Subnet (Interface: {iface})",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Critical" if anom else "Low",
        summary=f"Kernel ARP table inspection tracked {total} active bindings on {iface}. {len(anom)} duplicate MAC poisoning conflicts detected.",
        details=res,
        recommendations=["Enable Dynamic ARP Inspection (DAI) on managed network switches and enforce 802.1X port security."],
        data_source="OS_TELEMETRY",
        confidence="HIGH",
        verification_status="Confirmed Finding" if anom else "Inconclusive Result"
    )

# Module 5: DNS Query Analyzer
@router.post("/dns-analyzer")
def post_dns_analyzer(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_dns_queries(req.target)
    anom = res.get("anomalies_detected", [])
    a_records = res.get("records", {}).get("A_records", [])
    return ModuleResultResponse(
        tool_id="net-05",
        tool_name="DNS Query Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if anom else "Low",
        summary=f"Live DNS query for {req.target}: resolved {len(a_records)} A-records. {len(anom)} anomalous patterns flagged.",
        details=res,
        recommendations=["Enable DNSSEC validation and monitor high-entropy subdomain requests for DNS tunneling."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if a_records else "Potential Issue"
    )

# Module 6: Ping Sweep Tool
@router.post("/ping-sweep")
async def post_ping_sweep(req: PingSweepRequest) -> ModuleResultResponse:
    res = await run_ping_sweep(req.subnet)
    active = res.get("active_count", 0)
    probed = res.get("total_probed", 0)
    return ModuleResultResponse(
        tool_id="net-06",
        tool_name="Ping Sweep Tool",
        target=req.subnet,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"ICMP echo sweep discovered {active} active responsive hosts out of {probed} probed on subnet {req.subnet}.",
        details=res,
        recommendations=["Maintain asset inventory and ensure unauthorized devices do not reside in private subnets."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if active > 0 else "Inconclusive Result"
    )

# Module 7: MAC Address Lookup Tool
@router.get("/mac-lookup")
def get_mac_lookup(mac: str = Query("00:1E:10:AB:CD:EF")) -> ModuleResultResponse:
    res = lookup_mac_vendor(mac)
    return ModuleResultResponse(
        tool_id="net-07",
        tool_name="MAC Address Lookup Tool",
        target=mac,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"MAC {mac} resolved to IEEE OUI vendor: {res.get('vendor')}.",
        details=res,
        recommendations=["Maintain an updated IEEE OUI database for physical asset classification."],
        data_source="STATIC_ANALYSIS",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 8: Network Bandwidth Monitor
@router.get("/bandwidth")
def get_bandwidth() -> ModuleResultResponse:
    res = monitor_network_bandwidth()
    return ModuleResultResponse(
        tool_id="net-08",
        tool_name="Network Bandwidth Monitor",
        target="Host Network Adapters",
        status="ACTIVE",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Host I/O: Sent {res.get('bytes_sent_mb')} MB, Received {res.get('bytes_recv_mb')} MB across {len(res.get('active_interfaces', []))} active interfaces.",
        details=res,
        recommendations=["Configure egress volume threshold alerts to catch anomalous data exfiltration spikes."],
        data_source="OS_TELEMETRY",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 9: Geolocation IP Tracker
@router.post("/ip-geolocation")
def post_ip_geolocation(req: TargetRequest) -> ModuleResultResponse:
    res = get_ip_geolocation(req.target)
    src = res.get("data_source", "LIVE")
    conf = res.get("confidence", "HIGH")
    is_unavail = res.get("status") == "UNAVAILABLE"
    
    if is_unavail:
        summary_text = f"Geolocation lookup failed for {req.target}: {res.get('error', 'Service unreachable')}."
        sev = "Low"
    else:
        summary_text = f"Target {req.target} mapped to {res.get('city')}, {res.get('country')} ({res.get('org')}). Scope: {res.get('scope', 'Public')}."
        sev = "Info"

    return ModuleResultResponse(
        tool_id="net-09",
        tool_name="Geolocation IP Tracker",
        target=req.target,
        status="FAILED" if is_unavail else "COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity=sev,
        summary=summary_text,
        details=res,
        recommendations=["Restrict administrative ingress access to authorized geographic IP CIDR ranges."],
        data_source=src,
        confidence=conf,
        verification_status="Scan Failure" if is_unavail else "Confirmed Finding"
    )

# Module 10: DDoS Attack Simulator
@router.get("/ddos-simulator")
def get_ddos_simulator(target: str = Query("192.168.1.10"), pps: int = Query(5000)) -> ModuleResultResponse:
    res = simulate_ddos_attack(target, pps)
    is_high = pps > 3000
    return ModuleResultResponse(
        tool_id="net-10",
        tool_name="DDoS Attack Simulator",
        target=target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if is_high else "Low",
        summary=f"[EDUCATIONAL_MODEL] Mathematical traffic model for {pps} PPS. Mitigation threshold: {res.get('mitigation_threshold_pps')} PPS ({res.get('mitigation_status')}).",
        details=res,
        recommendations=["Implement upstream Anycast scrubbing centers and SYN-cookie kernel protection."],
        data_source="EDUCATIONAL_MODEL",
        confidence="HIGH",
        verification_status="Potential Issue"
    )

# Module 11: WiFi Network Analyzer
@router.get("/wifi-analyzer")
def get_wifi_analyzer() -> ModuleResultResponse:
    res = analyze_wifi_networks()
    networks_count = res.get("networks_found", 0)
    unenc = res.get("unencrypted_networks_warning", 0)
    adapter = res.get("active_interface", {})
    desc = adapter.get("description", "Wireless Adapter")
    state = res.get("wifi_adapter_status", "UNKNOWN")

    return ModuleResultResponse(
        tool_id="net-11",
        tool_name="WiFi Network Analyzer",
        target=f"WLAN Interface: {desc}",
        status="COMPLETED" if state == "CONNECTED" else "ACTIVE",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="High" if unenc > 0 else "Low",
        summary=f"WLAN adapter state: {state}. Discovered {networks_count} visible access points ({unenc} unencrypted/open).",
        details=res,
        recommendations=["Enforce WPA3-Personal or 802.1X Enterprise encryption across all production wireless access points."],
        data_source="OS_TELEMETRY",
        confidence="HIGH",
        verification_status="Confirmed Finding" if networks_count > 0 else "Inconclusive Result"
    )

# Module 12: TCP/IP Protocol Analyzer
@router.post("/tcp-analyzer")
def post_tcp_analyzer(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_tcp_ip_protocol(req.target)
    return ModuleResultResponse(
        tool_id="net-12",
        tool_name="TCP/IP Protocol Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"[PROTOCOL_SPECIFICATION] RFC 793 TCP 3-way handshake sequence and header breakdown for {req.target}.",
        details=res,
        recommendations=["Verify kernel sysctl TCP window scaling and selective acknowledgment (SACK) configuration."],
        data_source="PROTOCOL_SPECIFICATION",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 13: Network Topology Mapper
@router.get("/topology-mapper")
def get_topology_mapper() -> ModuleResultResponse:
    res = generate_network_topology()
    nodes = res.get("total_nodes", 0)
    edges = res.get("total_connections", 0)
    return ModuleResultResponse(
        tool_id="net-13",
        tool_name="Network Topology Mapper",
        target="Local LAN Subnet & Routing Gateway",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Real topology discovery mapped {nodes} nodes (Host, Gateway, Discovered LAN devices) with {edges} interconnect links.",
        details=res,
        recommendations=["Audit subnet topology periodically to ensure sensitive infrastructure remains behind dedicated firewall barriers."],
        data_source="OS_TELEMETRY",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

# Module 14: Packet Loss Analyzer
@router.post("/packet-loss")
def post_packet_loss(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_packet_loss(req.target)
    loss = res.get("packet_loss_percent", 0.0)
    avg_rtt = res.get("avg_rtt_ms", 0.0)
    jitter = res.get("jitter_ms", 0.0)
    sent = res.get("packets_sent", 5)
    recv = res.get("packets_received", 0)

    sev = "High" if loss > 25 else ("Medium" if loss > 0 else "Low")

    return ModuleResultResponse(
        tool_id="net-14",
        tool_name="Packet Loss Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity=sev,
        summary=f"ICMP probing for {req.target}: {recv}/{sent} packets received ({loss}% loss), Avg RTT: {avg_rtt}ms, Jitter: {jitter}ms.",
        details=res,
        recommendations=["Check network interface duplex configuration, cabling integrity, and intermediate router queue depths."],
        data_source="LIVE",
        confidence="HIGH",
        verification_status="Confirmed Finding" if recv > 0 else "Scan Failure"
    )

# Module 15: VPN Connection Monitor
@router.post("/vpn-monitor")
def post_vpn_monitor(req: TargetRequest) -> ModuleResultResponse:
    res = audit_vpn_leak(req.target)
    is_vpn = res.get("vpn_active", False)
    ifaces = res.get("vpn_virtual_interfaces", [])

    return ModuleResultResponse(
        tool_id="net-15",
        tool_name="VPN Connection Monitor",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if is_vpn else "Medium",
        summary=f"VPN Status: {'Active Encrypted Tunnel' if is_vpn else 'Direct Unencrypted Connection'}. Detected virtual adapters: {len(ifaces)}.",
        details=res,
        recommendations=["Route all management traffic through authenticated WireGuard/IPsec tunnels with strict DNS leak prevention."],
        data_source="OS_TELEMETRY",
        confidence="HIGH",
        verification_status="Confirmed Finding"
    )

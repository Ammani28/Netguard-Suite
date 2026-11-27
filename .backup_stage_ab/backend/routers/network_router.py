from fastapi import APIRouter, HTTPException, Query
from typing import Dict, Any, Optional
from datetime import datetime

from schemas import TargetRequest, PortScanRequest, PingSweepRequest, ModuleResultResponse
from services.network_service import (
    run_port_scanner, run_ping_sweep, analyze_dns_queries, lookup_mac_vendor,
    get_ip_geolocation, monitor_network_bandwidth, analyze_packet_loss, audit_vpn_leak
)
from services.simulation_service import (
    generate_live_packets, run_ids_simulation, detect_arp_spoofing, simulate_ddos_attack,
    analyze_wifi_networks, analyze_tcp_ip_protocol, generate_network_topology
)

router = APIRouter(prefix="/api/network", tags=["Network Defense Suite (Modules 1-15)"])

# Module 1: Network Packet Sniffer
@router.get("/packet-sniffer")
def get_packet_sniffer(count: int = Query(15, ge=1, le=50)) -> ModuleResultResponse:
    packets = generate_live_packets(count)
    return ModuleResultResponse(
        tool_id="net-01",
        tool_name="Network Packet Sniffer",
        target="All Interfaces",
        status="ACTIVE",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Captured {len(packets)} live network packets.",
        details={"packets": packets},
        recommendations=["Inspect unencrypted HTTP/DNS traffic for sensitive payload leakage."]
    )

# Module 2: Port Scanner
@router.post("/port-scanner")
async def post_port_scanner(req: PortScanRequest) -> ModuleResultResponse:
    res = await run_port_scanner(req.target, req.start_port, req.end_port)
    open_count = res.get("open_count", 0)
    sev = "High" if open_count > 5 else ("Medium" if open_count > 0 else "Low")
    return ModuleResultResponse(
        tool_id="net-02",
        tool_name="Port Scanner",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity=sev,
        summary=f"Found {open_count} open TCP ports out of {res.get('total_scanned')} scanned.",
        details=res,
        recommendations=["Close unnecessary open listening ports and enforce firewall ingress rules."]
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
        summary=f"IDS identified {res.get('alerts_generated')} security alerts matching signature database.",
        details=res,
        recommendations=["Isolate compromised host IP 198.51.100.77 and update firewall IPS rules."]
    )

# Module 4: ARP Spoofing Detector
@router.get("/arp-detector")
def get_arp_detector() -> ModuleResultResponse:
    res = detect_arp_spoofing()
    anom = res.get("arp_anomalies", [])
    return ModuleResultResponse(
        tool_id="net-04",
        tool_name="ARP Spoofing Detector",
        target="Local LAN Subnet",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Critical" if anom else "Low",
        summary=f"ARP Monitor detected {len(anom)} MAC address spoofing anomaly.",
        details=res,
        recommendations=["Enable Dynamic ARP Inspection (DAI) on switch ports and bind static ARP entries."]
    )

# Module 5: DNS Query Analyzer
@router.post("/dns-analyzer")
def post_dns_analyzer(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_dns_queries(req.target)
    anom = res.get("anomalies_detected", [])
    return ModuleResultResponse(
        tool_id="net-05",
        tool_name="DNS Query Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if anom else "Low",
        summary=f"Analyzed DNS records for {req.target}. {len(anom)} unusual patterns flagged.",
        details=res,
        recommendations=["Enable DNSSEC validation and monitor high-entropy subdomain requests."]
    )

# Module 6: Ping Sweep Tool
@router.post("/ping-sweep")
async def post_ping_sweep(req: PingSweepRequest) -> ModuleResultResponse:
    res = await run_ping_sweep(req.subnet)
    return ModuleResultResponse(
        tool_id="net-06",
        tool_name="Ping Sweep Tool",
        target=req.subnet,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Discovered {res.get('active_count')} active hosts on subnet {req.subnet}.",
        details=res,
        recommendations=["Ensure unassigned IP addresses do not host rogue or unauthorized network devices."]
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
        summary=f"MAC {mac} resolved to vendor: {res.get('vendor')}.",
        details=res,
        recommendations=["Maintain an updated IEEE OUI inventory for physical asset tracking."]
    )

# Module 8: Network Bandwidth Monitor
@router.get("/bandwidth")
def get_bandwidth() -> ModuleResultResponse:
    res = monitor_network_bandwidth()
    return ModuleResultResponse(
        tool_id="net-08",
        tool_name="Network Bandwidth Monitor",
        target="Local Host Interfaces",
        status="ACTIVE",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Total Received: {res.get('bytes_recv_mb')} MB | Sent: {res.get('bytes_sent_mb')} MB",
        details=res,
        recommendations=["Set threshold alerts for abnormal egress data spikes (Exfiltration detection)."]
    )

# Module 9: Geolocation IP Tracker
@router.post("/ip-geolocation")
def post_ip_geolocation(req: TargetRequest) -> ModuleResultResponse:
    res = get_ip_geolocation(req.target)
    return ModuleResultResponse(
        tool_id="net-09",
        tool_name="Geolocation IP Tracker",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"IP {req.target} located in {res.get('city')}, {res.get('country')} ({res.get('org')}).",
        details=res,
        recommendations=["Verify incoming admin connections originate from authorized geographic regions."]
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
        summary=f"Simulated {pps} PPS volumetric traffic. Mitigation status: {res.get('mitigation_status')}.",
        details=res,
        recommendations=["Deploy Anycast BGP routing and Cloudflare/AWS Shield DDoS scrubbing centers."]
    )

# Module 11: WiFi Network Analyzer
@router.get("/wifi-analyzer")
def get_wifi_analyzer() -> ModuleResultResponse:
    res = analyze_wifi_networks()
    return ModuleResultResponse(
        tool_id="net-11",
        tool_name="WiFi Network Analyzer",
        target="Wireless Spectrum",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if res.get("unencrypted_networks_warning") > 0 else "Low",
        summary=f"Discovered {res.get('networks_found')} WiFi access points. {res.get('unencrypted_networks_warning')} open network flagged.",
        details=res,
        recommendations=["Enforce WPA3 Enterprise encryption and disable broadcast SSIDs on sensitive internal APs."]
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
        summary=f"Analyzed TCP 3-Way Handshake sequence and protocol headers for {req.target}.",
        details=res,
        recommendations=["Ensure TCP SYN cookies are enabled in sysctl kernel parameters to prevent SYN floods."]
    )

# Module 13: Network Topology Mapper
@router.get("/topology-mapper")
def get_topology_mapper() -> ModuleResultResponse:
    res = generate_network_topology()
    return ModuleResultResponse(
        tool_id="net-13",
        tool_name="Network Topology Mapper",
        target="Infrastructure Segment",
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Info",
        summary=f"Mapped {res.get('total_nodes')} network nodes and {res.get('total_connections')} interconnect links.",
        details=res,
        recommendations=["Audit Network Topology regularly to isolate production database nodes from public DMZ."]
    )

# Module 14: Packet Loss Analyzer
@router.post("/packet-loss")
def post_packet_loss(req: TargetRequest) -> ModuleResultResponse:
    res = analyze_packet_loss(req.target)
    loss = res.get("packet_loss_percent", 0.0)
    return ModuleResultResponse(
        tool_id="net-14",
        tool_name="Packet Loss Analyzer",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Medium" if loss > 10 else "Low",
        summary=f"Target {req.target}: Packet Loss {loss}%, Avg RTT {res.get('avg_rtt_ms')}ms, Jitter {res.get('jitter_ms')}ms.",
        details=res,
        recommendations=["Check network interface duplex settings and cabling for physical degradation."]
    )

# Module 15: VPN Connection Monitor
@router.post("/vpn-monitor")
def post_vpn_monitor(req: TargetRequest) -> ModuleResultResponse:
    res = audit_vpn_leak(req.target)
    is_vpn = res.get("vpn_active", False)
    return ModuleResultResponse(
        tool_id="net-15",
        tool_name="VPN Connection Monitor",
        target=req.target,
        status="COMPLETED",
        timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        severity="Low" if is_vpn else "Medium",
        summary=f"VPN Status: {'Active Encrypted Tunnel' if is_vpn else 'Unencrypted Direct Connection'}.",
        details=res,
        recommendations=["Route all corporate endpoints through WireGuard / IPsec VPN tunnels with DNS kill-switch."]
    )

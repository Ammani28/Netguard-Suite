import random
import time
from datetime import datetime
from typing import Dict, Any, List

def generate_live_packets(count: int = 10) -> List[Dict[str, Any]]:
    """Capture & parse live simulated network packets."""
    protocols = ["TCP", "UDP", "ICMP", "DNS", "TLSv1.3", "HTTP/1.1"]
    sources = ["192.168.1.100", "192.168.1.105", "10.0.0.42", "172.16.0.12", "198.51.100.4"]
    destinations = ["142.250.190.46", "1.1.1.1", "192.168.1.1", "93.184.216.34", "157.240.22.35"]

    packets = []
    for i in range(count):
        proto = random.choice(protocols)
        src_port = random.randint(1024, 65535) if proto in ["TCP", "UDP", "TLSv1.3", "HTTP/1.1"] else "-"
        dst_port = random.choice([80, 443, 53, 22, 8080]) if proto in ["TCP", "UDP", "TLSv1.3", "HTTP/1.1"] else "-"
        
        flags = []
        if proto == "TCP":
            flags = random.choice([["SYN"], ["ACK"], ["SYN", "ACK"], ["PSH", "ACK"], ["FIN", "ACK"]])

        packets.append({
            "id": i + 1,
            "timestamp": datetime.utcnow().strftime("%H:%M:%S.%f")[:-3],
            "src_ip": random.choice(sources),
            "src_port": src_port,
            "dst_ip": random.choice(destinations),
            "dst_port": dst_port,
            "protocol": proto,
            "length_bytes": random.randint(54, 1500),
            "tcp_flags": flags,
            "ttl": random.choice([64, 128, 255]),
            "info": f"{proto} Data Transmission payload segment #{i+101}"
        })

    return packets

def run_ids_simulation() -> Dict[str, Any]:
    """Real-time Network Intrusion Detection System (IDS) signature alert simulator."""
    rules_triggered = [
        {
            "signature_id": "ET-EXPLOIT-001",
            "rule_name": "Possible SQL Injection Attempt in HTTP GET Parameter",
            "severity": "CRITICAL",
            "category": "Web Application Attack",
            "src_ip": "198.51.100.77",
            "dst_ip": "192.168.1.10",
            "matched_payload": "GET /products.php?id=1%27%20UNION%20SELECT%20null,username,password%20FROM%20users--",
            "action_taken": "ALERT_LOGGED"
        },
        {
            "signature_id": "ET-SCAN-004",
            "rule_name": "Nmap TCP Port Scan Detected (XMAS / FIN Scan)",
            "severity": "HIGH",
            "category": "Reconnaissance",
            "src_ip": "203.0.113.45",
            "dst_ip": "192.168.1.1",
            "matched_payload": "TCP Flags: FIN, URG, PSH set across 100 ports in 1 second",
            "action_taken": "IP_TEMPORARILY_BLOCKED"
        },
        {
            "signature_id": "ET-MALWARE-012",
            "rule_name": "Suspicious DNS Request for Known Command & Control Domain",
            "severity": "HIGH",
            "category": "Malware Activity",
            "src_ip": "192.168.1.105",
            "dst_ip": "8.8.8.8",
            "matched_payload": "DNS Query: x923kldsf-botnet-c2.evil-domain.com",
            "action_taken": "ALERT_LOGGED"
        }
    ]

    return {
        "ids_status": "ACTIVE_MONITORING",
        "total_rules_evaluated": 12450,
        "alerts_generated": len(rules_triggered),
        "threat_summary": {
            "CRITICAL": 1,
            "HIGH": 2,
            "MEDIUM": 0,
            "LOW": 0
        },
        "alerts": rules_triggered
    }

def detect_arp_spoofing() -> Dict[str, Any]:
    """Monitor ARP packets and alert on MAC address IP binding anomalies."""
    arp_table = [
        {"ip": "192.168.1.1", "mac": "00:1E:10:AB:CD:EF", "vendor": "Cisco Gateway", "status": "NORMAL"},
        {"ip": "192.168.1.100", "mac": "3C:D9:2B:12:34:56", "vendor": "Workstation HP", "status": "NORMAL"},
        {"ip": "192.168.1.105", "mac": "00:0C:29:88:99:AA", "vendor": "Server VMware", "status": "NORMAL"}
    ]

    # Insert simulated ARP Poisoning Duplicate MAC anomaly alert
    anomalies = [
        {
            "alert_type": "DUPLICATE_MAC_SPOOFING",
            "severity": "CRITICAL",
            "target_ip": "192.168.1.1 (Gateway)",
            "legitimate_mac": "00:1E:10:AB:CD:EF",
            "spoofed_mac": "3C:D9:2B:12:34:56",
            "attacker_ip": "192.168.1.100",
            "detail": "ARP Poisoning detected! Attacker is claiming Gateway IP using duplicate MAC address."
        }
    ]

    return {
        "arp_monitoring": "ACTIVE",
        "total_hosts_tracked": len(arp_table),
        "arp_anomalies": anomalies,
        "arp_cache_table": arp_table
    }

def simulate_ddos_attack(target_ip: str, pps_rate: int = 5000) -> Dict[str, Any]:
    """Educational tool simulating volumetric traffic spikes and rate-limiting mitigation thresholds."""
    baseline_pps = 150
    mitigation_threshold_pps = 3000
    
    is_overflow = pps_rate > mitigation_threshold_pps
    cpu_impact = min(99, int((pps_rate / 6000) * 85) + 10)
    packet_drop_rate = round(max(0.0, (pps_rate - mitigation_threshold_pps) / pps_rate * 100), 1) if is_overflow else 0.0

    return {
        "target_ip": target_ip,
        "simulated_pps": pps_rate,
        "baseline_normal_pps": baseline_pps,
        "mitigation_threshold_pps": mitigation_threshold_pps,
        "mitigation_status": "ENGAGED_SYN_COOKIE_SCRUBBING" if is_overflow else "NORMAL_PASS_THROUGH",
        "server_cpu_load_percent": cpu_impact,
        "scrubbing_center_dropped_percent": packet_drop_rate,
        "system_resilience": "STABLE" if pps_rate < 8000 else "DEGRADED"
    }

def analyze_wifi_networks() -> Dict[str, Any]:
    """Scan and display wireless network SSIDs, encryption, and signal strengths."""
    simulated_networks = [
        {"ssid": "Corp_Secure_5G", "bssid": "A4:B2:39:10:20:30", "rssi_dbm": -42, "signal_quality": "95%", "security": "WPA3-Enterprise", "channel": 36, "band": "5GHz"},
        {"ssid": "NetGuard_Guest", "bssid": "A4:B2:39:10:20:31", "rssi_dbm": -58, "signal_quality": "78%", "security": "WPA2-PSK", "channel": 6, "band": "2.4GHz"},
        {"ssid": "IoT_Devices_Isolated", "bssid": "00:1E:10:44:55:66", "rssi_dbm": -74, "signal_quality": "52%", "security": "WPA2-Personal", "channel": 11, "band": "2.4GHz"},
        {"ssid": "Open_Free_WiFi", "bssid": "12:34:56:78:90:AB", "rssi_dbm": -82, "signal_quality": "35%", "security": "OPEN (UNENCRYPTED)", "channel": 1, "band": "2.4GHz"}
    ]

    return {
        "wifi_adapter_status": "SCANNING_COMPLETE",
        "networks_found": len(simulated_networks),
        "unencrypted_networks_warning": 1,
        "networks": simulated_networks
    }

def analyze_tcp_ip_protocol(target: str) -> Dict[str, Any]:
    """Visualize TCP 3-way handshake and protocol headers."""
    handshake = [
        {"step": 1, "sender": "Client (192.168.1.100)", "receiver": f"Server ({target})", "flag": "SYN", "seq": 1000, "ack": 0, "status": "Initiating Connection"},
        {"step": 2, "sender": f"Server ({target})", "receiver": "Client (192.168.1.100)", "flag": "SYN-ACK", "seq": 5000, "ack": 1001, "status": "Acknowledging & Requesting Sync"},
        {"step": 3, "sender": "Client (192.168.1.100)", "receiver": f"Server ({target})", "flag": "ACK", "seq": 1001, "ack": 5001, "status": "Connection Established"}
    ]

    header_breakdown = {
        "ip_header": {"version": 4, "ihl": 5, "tos": 0, "total_length": 60, "ttl": 64, "protocol": "TCP (6)"},
        "tcp_header": {"source_port": 54321, "dest_port": 443, "seq_num": 1001, "ack_num": 5001, "window_size": 65535, "checksum": "0x7F2A"}
    }

    return {
        "target": target,
        "connection_state": "ESTABLISHED",
        "handshake_steps": handshake,
        "header_fields": header_breakdown
    }

def generate_network_topology() -> Dict[str, Any]:
    """Auto-discover and generate node map of connected devices."""
    nodes = [
        {"id": "node-1", "label": "Core Firewall & Gateway", "ip": "192.168.1.1", "type": "firewall", "status": "online"},
        {"id": "node-2", "label": "Core L3 Switch", "ip": "192.168.1.2", "type": "switch", "status": "online"},
        {"id": "node-3", "label": "Web Application Server", "ip": "192.168.1.10", "type": "server", "status": "online"},
        {"id": "node-4", "label": "Database Cluster Node", "ip": "192.168.1.11", "type": "database", "status": "online"},
        {"id": "node-5", "label": "Workstation-Alpha", "ip": "192.168.1.100", "type": "workstation", "status": "online"},
        {"id": "node-6", "label": "Wireless Access Point", "ip": "192.168.1.150", "type": "wifi", "status": "online"},
    ]

    edges = [
        {"source": "node-1", "target": "node-2", "link_speed": "10 Gbps Fiber"},
        {"source": "node-2", "target": "node-3", "link_speed": "1 Gbps Copper"},
        {"source": "node-2", "target": "node-4", "link_speed": "1 Gbps Copper"},
        {"source": "node-2", "target": "node-5", "link_speed": "1 Gbps Copper"},
        {"source": "node-2", "target": "node-6", "link_speed": "1 Gbps Copper"}
    ]

    return {
        "topology_status": "DISCOVERY_COMPLETE",
        "total_nodes": len(nodes),
        "total_connections": len(edges),
        "nodes": nodes,
        "edges": edges
    }

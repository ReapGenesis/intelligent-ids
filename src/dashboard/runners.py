import time
import pyshark
from src.capture.offline_pcap import analyze_pcap
from src.intel.blocklist import load_blocklist, check_ip
from src.intel.abuseipdb import check_ip_abuseipdb

def run_offline_scan(pcap_path="data/pcaps/sample_http.pcap", abuse_threshold=50):
    blocklist = load_blocklist("data/blocklist.txt")
    abuse_cache = {}

    results = analyze_pcap(pcap_path)
    out = []

    for event in results:
        src_flagged = check_ip(event["src_ip"], blocklist)
        dst_flagged = check_ip(event["dst_ip"], blocklist)

        if src_flagged or dst_flagged:
            event["alert"] = "BLOCKLIST_MATCH"
            out.append(event)
            continue

        dst_ip = event.get("dst_ip")
        if dst_ip:
            if dst_ip not in abuse_cache:
                try:
                    abuse_cache[dst_ip] = check_ip_abuseipdb(dst_ip)
                except Exception:
                    out.append(event)
                    continue

            score = abuse_cache[dst_ip].get("abuseConfidenceScore", 0)
            if score >= abuse_threshold:
                event["alert"] = "ABUSEIPDB_MATCH"
                event["abuseipdb"] = abuse_cache[dst_ip]

        out.append(event)

    return out


def run_live_sniff(interface="enp0s3", duration_sec=30, abuse_threshold=50):
    blocklist = load_blocklist("data/blocklist.txt")
    abuse_cache = {}

    capture = pyshark.LiveCapture(interface=interface, bpf_filter="ip")
    out = []

    start = time.time()
    for pkt in capture.sniff_continuously():
        if time.time() - start > duration_sec:
            break

        if not hasattr(pkt, "ip"):
            continue

        event = {
            "timestamp": pkt.sniff_time.isoformat() if getattr(pkt, "sniff_time", None) else None,
            "src_ip": pkt.ip.src,
            "dst_ip": pkt.ip.dst,
            "protocol": int(pkt.ip.proto) if hasattr(pkt.ip, "proto") else None,
        }

        # Offline blocklist first
        if check_ip(event["src_ip"], blocklist) or check_ip(event["dst_ip"], blocklist):
            event["alert"] = "BLOCKLIST_MATCH"
            out.append(event)
            continue

        # AbuseIPDB (only if needed + cached)
        dst_ip = event["dst_ip"]
        if dst_ip not in abuse_cache:
            try:
                abuse_cache[dst_ip] = check_ip_abuseipdb(dst_ip)
            except Exception:
                out.append(event)
                continue

        score = abuse_cache[dst_ip].get("abuseConfidenceScore", 0)
        if score >= abuse_threshold:
            event["alert"] = "ABUSEIPDB_MATCH"
            event["abuseipdb"] = abuse_cache[dst_ip]

        out.append(event)

    try:
        capture.close()
    except Exception:
        pass

    return out

import time
import pyshark

from src.intel.blocklist import load_blocklist, check_ip
from src.intel.abuseipdb import check_ip_abuseipdb


def detect_event(event, blocklist, abuse_cache, abuse_threshold=50):
    """
    Apply layered detection:
      1) Offline blocklist
      2) AbuseIPDB reputation (cached)
    """
    src_ip = event.get("src_ip")
    dst_ip = event.get("dst_ip")

    # Offline blocklist check
    if (src_ip and check_ip(src_ip, blocklist)) or (dst_ip and check_ip(dst_ip, blocklist)):
        event["alert"] = "BLOCKLIST_MATCH"
        return event

    # AbuseIPDB check (only for dst_ip, cached)
    if dst_ip:
        if dst_ip not in abuse_cache:
            try:
                abuse_cache[dst_ip] = check_ip_abuseipdb(dst_ip)
            except Exception as e:
                # If AbuseIPDB fails (rate limit/network), we still keep IDS running
                event["info"] = f"AbuseIPDB check failed: {e}"
                return event

        score = abuse_cache[dst_ip].get("abuseConfidenceScore", 0)
        if score >= abuse_threshold:
            event["alert"] = "ABUSEIPDB_MATCH"
            event["abuseipdb"] = abuse_cache[dst_ip]

    return event


def sniff_live(interface="enp0s3", duration_sec=30, bpf_filter="ip"):
    """
    Live sniff on a network interface for a fixed duration.
    Uses tshark under the hood via pyshark.

    RFC references (for report + small code comments):
    - IPv4 parsing concept: RFC 791 (src/dst/protocol fields)
    - TCP/UDP identification: RFC 793 / RFC 768 (by protocol numbers)
    """
    blocklist = load_blocklist("data/blocklist.txt")
    abuse_cache = {}

    capture = pyshark.LiveCapture(interface=interface, bpf_filter=bpf_filter)

    start = time.time()
    print(f"[INFO] Live sniffing on {interface} for {duration_sec}s (filter: {bpf_filter})...")

    try:
        for pkt in capture.sniff_continuously():
            if time.time() - start > duration_sec:
                break

            # Only handle IPv4 packets here to keep it simple
            if not hasattr(pkt, "ip"):
                continue

            # RFC 791 fields (IPv4)
            event = {
                "timestamp": getattr(pkt, "sniff_time", None).isoformat() if getattr(pkt, "sniff_time", None) else None,
                "src_ip": pkt.ip.src,
                "dst_ip": pkt.ip.dst,
                "protocol": int(pkt.ip.proto) if hasattr(pkt.ip, "proto") else None,
            }

            event = detect_event(event, blocklist, abuse_cache, abuse_threshold=50)

            if "alert" in event:
                print("[ALERT]", event)
            else:
                print("[OK]", event)

    finally:
        try:
            capture.close()
        except Exception:
            pass

    print("[INFO] Live sniff finished.")


if __name__ == "__main__":
    sniff_live(interface="enp0s3", duration_sec=30, bpf_filter="ip")

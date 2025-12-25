from scapy.all import rdpcap, IP
from datetime import datetime
from src.intel.blocklist import load_blocklist, check_ip
from src.intel.abuseipdb import check_ip_abuseipdb


def analyze_pcap(pcap_path):
    """
    Reads a PCAP file and extracts basic network information
    from each IP packet.
    """

    packets = rdpcap(pcap_path)
    events = []

    for pkt in packets:
        if IP in pkt:
            event = {
                "timestamp": datetime.fromtimestamp(float(pkt.time)).isoformat(),
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "protocol": pkt[IP].proto
            }
            events.append(event)

    return events


if __name__ == "__main__":
    pcap_file = "data/pcaps/sample_http.pcap"
    blocklist_path = "data/blocklist.txt"

    blocklist = load_blocklist(blocklist_path)
    results = analyze_pcap(pcap_file)

    for event in results:
        src_flagged = check_ip(event["src_ip"], blocklist)
        dst_flagged = check_ip(event["dst_ip"], blocklist)

        if src_flagged or dst_flagged:
            event["alert"] = "BLOCKLIST_MATCH"
            print("[ALERT]", event)

        else:
            try:
                abuse_result = check_ip_abuseipdb(event["dst_ip"])

                if abuse_result["abuseConfidenceScore"] >= 50:
                    event["alert"] = "ABUSEIPDB_MATCH"
                    event["abuseipdb"] = abuse_result
                    print("[ALERT]", event)
                else:
                    print("[OK]", event)

            except Exception as e:
                print("[INFO] AbuseIPDB check failed:", e)
                print("[OK]", event)

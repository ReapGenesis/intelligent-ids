from scapy.all import rdpcap, IP
from datetime import datetime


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
    results = analyze_pcap(pcap_file)

    for r in results[:10]:  # show only first 10 packets
        print(r)

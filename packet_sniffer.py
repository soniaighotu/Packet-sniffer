from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

LOG_FILE = "packet_log.txt"

def get_protocol_name(packet):
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    elif ICMP in packet:
        return "ICMP"
    else:
        return "OTHER"

def get_payload(packet):
    if Raw in packet:
        return packet[Raw].load[:30]
    else:
        return b"No payload"

def log_to_file(message):
    with open(LOG_FILE, "a") as f:
        f.write(message + "\n")

def packet_callback(packet):
    if IP in packet:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = get_protocol_name(packet)
        port_info = ""

        if TCP in packet:
            port_info = f" SrcPort={packet[TCP].sport} DstPort={packet[TCP].dport}"
        elif UDP in packet:
            port_info = f" SrcPort={packet[UDP].sport} DstPort={packet[UDP].dport}"

        payload = get_payload(packet)

        log_message = (
            f"[{timestamp}] {ip_src} -> {ip_dst} "
            f"Protocol={protocol}{port_info} "
            f"PayloadPreview={payload}"
        )

        print(log_message)
        log_to_file(log_message)

print("Starting packet capture... Press Ctrl+C to stop.")
sniff(prn=packet_callback, count=10)


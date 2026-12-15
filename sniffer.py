import os
from datetime import datetime
from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, Raw

# Files save aagura folder (script irukura folder)
BASE = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE, "sniffer_log.txt")
PCAP_FILE = os.path.join(BASE, "capture.pcap")

captured = []

def log(line):
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def process(pkt):
    if IP not in pkt:
        return
    captured.append(pkt)
    time = datetime.now().strftime("%H:%M:%S")
    src, dst = pkt[IP].src, pkt[IP].dst
    sport = dport = "-"
    flags = ""

    if TCP in pkt:
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        flags = str(pkt[TCP].flags)
    elif UDP in pkt:
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        proto = "ICMP"
    else:
        proto = str(pkt[IP].proto)

    log(f"[{time}] {proto:4} {src}:{sport} -> {dst}:{dport} len={len(pkt)} {flags}")

    if Raw in pkt:
        data = bytes(pkt[Raw].load)[:80]
        log(f"    Payload: {data}")

print("Sniffing started... (browser la http://httpforever.com refresh pannunga)")
sniff(filter="tcp port 80 or udp port 53", prn=process, count=30, store=False)

wrpcap(PCAP_FILE, captured)
print(f"Done. Log: {LOG_FILE}")
print(f"Pcap: {PCAP_FILE}")

from scapy.all import sniff, IP, TCP

def packet_handler(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto

        if TCP in packet:
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            print(f"[+] {src}:{sport} --> {dst}:{dport} | TCP")
        else:
            print(f"[+] {src} --> {dst} | Protocol: {proto}")

sniff(iface="tun0", prn=packet_handler, count=20)

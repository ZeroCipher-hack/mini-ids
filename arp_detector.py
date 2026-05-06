from scapy.all import sniff, ARP
from datetime import datetime
import sqlite3

# Database file
DB_NAME = "/home/akramov/scans.db"

# IP -> MAC mapping
arp_table = {}


def init_db():
    """
    SQLite bazani yaratish
    """
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS arp_spoof (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            old_mac TEXT,
            new_mac TEXT
        )
    """)

    conn.commit()
    conn.close()


def log_arp(ip, old_mac, new_mac):
    """
    ARP spoof holatini bazaga yozish
    """
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO arp_spoof (timestamp, ip, old_mac, new_mac)
        VALUES (?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ip,
        old_mac,
        new_mac
    ))

    conn.commit()
    conn.close()


def log_alert(sender_ip, old_mac, new_mac):
    """
    Alertni terminalga chiqarish va bazaga yozish
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n[!!!] ARP SPOOF ANIQLANDI")
    print(f"Time: {timestamp}")
    print(f"IP: {sender_ip}")
    print(f"Old MAC: {old_mac}")
    print(f"New MAC: {new_mac}")
    print("[!!!] Man-in-the-middle ehtimoli mavjud\n")

    # Bazaga yozish
    log_arp(sender_ip, old_mac, new_mac)


def packet_handler(packet):
    """
    ARP packet handler
    """
    if ARP in packet and packet[ARP].op == 2:  # ARP Reply

        sender_ip = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc

        # IP avval ko‘rilgan bo‘lsa
        if sender_ip in arp_table:

            old_mac = arp_table[sender_ip]

            # MAC o‘zgargan bo‘lsa
            if old_mac != sender_mac:
                log_alert(sender_ip, old_mac, sender_mac)

                # Yangilash
                arp_table[sender_ip] = sender_mac

        else:
            # Yangi IP -> MAC mapping
            arp_table[sender_ip] = sender_mac
            print(f"[ARP] Learned: {sender_ip} -> {sender_mac}")


def main():
    print("[*] ARP Spoof detector ishga tushdi...")
    print("[*] ARP reply paketlar kuzatilmoqda...\n")

    # Database initialize
    init_db()

    sniff(
        iface="wlan0",   # kerak bo‘lsa eth0 ga almashtir
        filter="arp",
        prn=packet_handler,
        store=False
    )


if __name__ == "__main__":
    main()

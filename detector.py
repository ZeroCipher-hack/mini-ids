from apscheduler.schedulers.background import BackgroundScheduler
from report import generate_report
from dotenv import load_dotenv
import os
import requests
import time
import sqlite3
from datetime import datetime
from collections import defaultdict, deque

from scapy.all import sniff, IP, TCP

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN")
CHAT_ID = os.getenv("CHAT_ID")

print("[DEBUG] Telegram configured:", bool(BOT_TOKEN and CHAT_ID))


# -------------------------
# TELEGRAM FUNCTION
# -------------------------
def send_telegram(message):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"

    data = {
        "chat_id": CHAT_ID,
        "text": message
    }

    try:
        requests.post(url, data=data, timeout=5)
    except Exception as e:
        print("[Telegram Error]", e)


# -------------------------
# DB CONFIG
# -------------------------
DB_NAME = "/home/akramov/scans.db"

PORT_THRESHOLD = 10
TIME_WINDOW = 60

scan_tracker = defaultdict(set)
first_seen = {}
alerted_ips = set()

brute_tracker = defaultdict(deque)
BRUTE_THRESHOLD = 5
BRUTE_WINDOW = 5
brute_alerted = set()


# -------------------------
# SEVERITY FUNCTIONS
# -------------------------
def get_severity_scan(port_count):
    if port_count < 10:
        return "LOW"
    elif port_count <= 50:
        return "MEDIUM"
    else:
        return "HIGH"


def get_severity_brute(count):
    if count <= 10:
        return "LOW"
    elif count <= 20:
        return "MEDIUM"
    else:
        return "HIGH"


# -------------------------
# INIT DB
# -------------------------
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            port_count INTEGER,
            ports TEXT,
            severity TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bruteforce (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            attempt_count INTEGER,
            severity TEXT
        )
    """)

    conn.commit()
    conn.close()


# -------------------------
# LOG FUNCTIONS
# -------------------------
def log_scan(src_ip, ports):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    port_count = len(ports)
    severity = get_severity_scan(port_count)

    cursor.execute("""
        INSERT INTO scans (
            timestamp,
            src_ip,
            port_count,
            ports,
            severity
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        src_ip,
        port_count,
        ",".join(map(str, sorted(ports))),
        severity
    ))

    conn.commit()
    conn.close()


def log_brute(src_ip, count):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    severity = get_severity_brute(count)

    cursor.execute("""
        INSERT INTO bruteforce (
            timestamp,
            src_ip,
            attempt_count,
            severity
        )
        VALUES (?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        src_ip,
        count,
        severity
    ))

    conn.commit()
    conn.close()


# -------------------------
# PACKET HANDLER
# -------------------------
def packet_handler(packet):
    if IP in packet and TCP in packet:

        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        current_time = time.time()

        # ---------------- PORT SCAN ----------------
        if packet[TCP].flags == "S":

            if src_ip not in first_seen:
                first_seen[src_ip] = current_time

            if current_time - first_seen[src_ip] > TIME_WINDOW:
                scan_tracker[src_ip].clear()
                first_seen[src_ip] = current_time

                if src_ip in alerted_ips:
                    alerted_ips.remove(src_ip)

            scan_tracker[src_ip].add(dst_port)

            if (
                len(scan_tracker[src_ip]) > PORT_THRESHOLD
                and src_ip not in alerted_ips
            ):
                ports = scan_tracker[src_ip]
                severity = get_severity_scan(len(ports))

                print(f"\n[!!!] PORT SCAN ANIQLANDI: {src_ip} | {severity}")
                print(f"Ports: {sorted(ports)}\n")

                log_scan(src_ip, ports)

                send_telegram(
                    f"🚨 PORT SCAN [{severity}]\nIP: {src_ip}\nPorts: {sorted(ports)}"
                )

                alerted_ips.add(src_ip)

        # ---------------- BRUTE FORCE ----------------
        if dst_port == 22 and packet[TCP].flags == "S":

            brute_tracker[src_ip].append(current_time)

            while (
                brute_tracker[src_ip]
                and current_time - brute_tracker[src_ip][0] > BRUTE_WINDOW
            ):
                brute_tracker[src_ip].popleft()

            if (
                len(brute_tracker[src_ip]) > BRUTE_THRESHOLD
                and src_ip not in brute_alerted
            ):
                count = len(brute_tracker[src_ip])
                severity = get_severity_brute(count)

                print(f"\n[!!!] SSH BRUTE FORCE ANIQLANDI: {src_ip} | {severity}")
                print(f"Attempts: {count}\n")

                log_brute(src_ip, count)

                send_telegram(
                    f"🚨 SSH BRUTE FORCE [{severity}]\nIP: {src_ip}\nAttempts: {count}"
                )

                brute_alerted.add(src_ip)


# -------------------------
# MAIN
# -------------------------
def main():
    print("[*] Initializing DB...")
    init_db()

    print("[*] Sending test Telegram message...")
    send_telegram("🚀 IDS SYSTEM STARTED")

    print("[*] Starting scheduler...")

    scheduler = BackgroundScheduler()

    # Daily report
    scheduler.add_job(
        generate_report,
        'cron',
        hour=23,
        minute=0
    )

    scheduler.start()

    print("[*] Scheduler started.")
    print("[*] Sniffing started...\n")

    sniff(
        iface="tun0",
        filter="tcp",
        prn=packet_handler,
        store=False
    )


if __name__ == "__main__":
    main()

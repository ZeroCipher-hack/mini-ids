from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
import sqlite3
from datetime import date

DB_NAME = "/home/akramov/scans.db"


def get_today_scans():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM scans
        WHERE date(timestamp) = date('now')
        ORDER BY id DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_today_brute():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM bruteforce
        WHERE date(timestamp) = date('now')
        ORDER BY id DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_today_arp():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM arp_spoof
        WHERE date(timestamp) = date('now')
        ORDER BY id DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return rows


def generate_report():
    today = date.today().strftime("%Y-%m-%d")
    filename = f"/home/akramov/report_{today}.pdf"

    scans = get_today_scans()
    brutes = get_today_brute()
    arps = get_today_arp()

    c = canvas.Canvas(filename, pagesize=A4)
    width, height = A4
    y = height - 60

    # Sarlavha
    c.setFont("Helvetica-Bold", 20)
    c.drawString(50, y, f"IDS Kunlik Hisobot — {today}")
    y -= 40

    # Statistika
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "Statistika:")
    y -= 25

    c.setFont("Helvetica", 11)
    c.drawString(50, y, f"Port Scan: {len(scans)} ta hodisa")
    y -= 20

    c.drawString(50, y, f"Brute Force: {len(brutes)} ta hodisa")
    y -= 20

    c.drawString(50, y, f"ARP Spoof: {len(arps)} ta hodisa")
    y -= 20

    c.drawString(
        50,
        y,
        f"Jami: {len(scans) + len(brutes) + len(arps)} ta hodisa"
    )
    y -= 40

    # Port Scan loglari
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "Port Scan Loglari:")
    y -= 25

    c.setFont("Helvetica", 9)

    if scans:
        for row in scans:
            line = f"[{row[1]}] IP: {row[2]} | Portlar: {row[3]} ta"
            c.drawString(50, y, line)
            y -= 18

            if y < 80:
                c.showPage()
                y = height - 60
                c.setFont("Helvetica", 9)
    else:
        c.drawString(50, y, "Bugun port scan aniqlanmadi.")
        y -= 20

    # Brute Force loglari
    y -= 20
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "Brute Force Loglari:")
    y -= 25

    c.setFont("Helvetica", 9)

    if brutes:
        for row in brutes:
            line = f"[{row[1]}] IP: {row[2]} | Urinishlar: {row[3]}"
            c.drawString(50, y, line)
            y -= 18

            if y < 80:
                c.showPage()
                y = height - 60
                c.setFont("Helvetica", 9)
    else:
        c.drawString(50, y, "Bugun brute force aniqlanmadi.")
        y -= 20

    # ARP Spoof loglari
    y -= 20
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, y, "ARP Spoof Loglari:")
    y -= 25

    c.setFont("Helvetica", 9)

    if arps:
        for row in arps:
            line = (
                f"[{row[1]}] IP: {row[2]} | "
                f"Old MAC: {row[3]} | New MAC: {row[4]}"
            )
            c.drawString(50, y, line)
            y -= 18

            if y < 80:
                c.showPage()
                y = height - 60
                c.setFont("Helvetica", 9)
    else:
        c.drawString(50, y, "Bugun ARP spoof aniqlanmadi.")
        y -= 20

    c.save()

    print(f"[*] Hisobot saqlandi: {filename}")


if __name__ == "__main__":
    generate_report()

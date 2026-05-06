import sqlite3
from flask import Flask, render_template

app = Flask(__name__)

DB_NAME = "/home/akramov/scans.db"


def get_scans():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_bruteforce():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM bruteforce ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows


def get_arp():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM arp_spoof ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows


# 🔥 YANGI: TOP ATTACKERS
def get_top_attackers():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT src_ip, COUNT(*) as total
        FROM scans
        GROUP BY src_ip
        ORDER BY total DESC
        LIMIT 5
    """)

    rows = cursor.fetchall()
    conn.close()
    return rows


@app.route("/")
def index():
    scans = get_scans()
    bruteforce = get_bruteforce()
    arp = get_arp()
    top = get_top_attackers()

    return render_template(
        "index.html",
        scans=scans,
        bruteforce=bruteforce,
        arp=arp,
        top=top
    )


if __name__ == "__main__":
    app.run(debug=True)

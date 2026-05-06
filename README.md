# Mini IDS/SIEM — Real Vaqtda Tarmoq Hujumlarini Aniqlash Tizimi

## Loyiha haqida
Jizzakh Cyber Security Challenge 2026 uchun ishlab chiqilgan.
Mahalliy tarmoqlarda kiberhujumlarni real vaqtda aniqlash va ogohlantirish tizimi.

## Imkoniyatlar
- Port Scan aniqlash
- SSH Brute Force aniqlash  
- ARP Spoofing aniqlash
- Severity darajasi (LOW/MEDIUM/HIGH)
- Telegram ogohlantirish
- Web Dashboard
- Kunlik PDF hisobot
- Top Attackers statistikasi

## Texnologiyalar
- Python 3
- Scapy — paket tahlil
- Flask — web dashboard
- SQLite — ma'lumotlar bazasi
- ReportLab — PDF hisobot
- Telegram Bot API — ogohlantirish

## Ishga tushurish

### O'rnatish
pip install -r requirements.txt

### Sozlash
.env faylini yarating:
BOT_TOKEN=sening_bot_tokenin
CHAT_ID=sening_chat_idin

### Ishga tushurish
sudo ./start.sh

## Fayl strukturasi
mini-ids/
├── detector.py       # Asosiy IDS engine
├── arp_detector.py   # ARP spoof detector
├── dashboard.py      # Web dashboard
├── report.py         # PDF hisobot
├── start.sh          # Ishga tushurish skripti
├── templates/
│   └── index.html    # Dashboard UI
└── .env              # Sozlamalar (gitignore da)

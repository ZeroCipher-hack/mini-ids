# Mini IDS/SIEM

Real-time network intrusion detection and security monitoring system built for **Jizzakh Cyber Security Challenge 2026**.

Mini IDS captures network traffic, detects common attack patterns, stores security events, and provides dashboard-based monitoring and Telegram alerting.

## Features

- Port scan detection
- SSH brute-force detection
- ARP spoofing detection
- Severity classification: `LOW` / `MEDIUM` / `HIGH`
- Telegram security alerts
- Web dashboard
- Daily PDF security reports
- Top attackers statistics

## Architecture

```text
Network Traffic
      │
      ▼
    Scapy
      │
      ▼
 Detection Engine
   │    │    │
   │    │    └── ARP Spoofing
   │    └─────── SSH Brute Force
   └──────────── Port Scan
      │
      ▼
 Event / Severity Processing
      │
      ├──────────────► SQLite
      ├──────────────► Telegram Alerts
      └──────────────► Flask Dashboard
                         │
                         ▼
                    PDF Reports
```

## Tech Stack

| Area | Technology |
|---|---|
| Language | Python 3 |
| Packet analysis | Scapy |
| Web dashboard | Flask |
| Database | SQLite |
| Reports | ReportLab |
| Notifications | Telegram Bot API |

## Getting Started

### Install dependencies

```bash
pip install -r requirements.txt
```

### Configure environment

Create a `.env` file:

```env
BOT_TOKEN=your_bot_token
CHAT_ID=your_chat_id
```

Do not commit real credentials or production secrets.

### Run

```bash
sudo ./start.sh
```

Packet capture may require elevated privileges depending on the operating system and interface configuration.

## Project Structure

```text
mini-ids/
├── detector.py        # Main IDS engine
├── arp_detector.py    # ARP spoofing detector
├── dashboard.py       # Flask dashboard
├── report.py          # PDF report generation
├── start.sh           # Startup script
├── templates/
│   └── index.html     # Dashboard UI
├── requirements.txt
└── .env               # Local configuration (ignored by Git)
```

## Security Notes

This project is intended for authorized network monitoring and security testing in environments where you have permission to capture and inspect traffic.

Never place real credentials, tokens, personal data, or production logs in the repository.

## Roadmap

- [ ] Expand detection rule coverage
- [ ] Add configurable thresholds
- [ ] Improve event persistence and retention
- [ ] Add automated tests
- [ ] Add containerized deployment
- [ ] Add richer incident investigation views

## Project Status

**Active development.**

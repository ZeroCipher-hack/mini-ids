#!/bin/bash
source /home/akramov/venv/bin/activate

echo "[*] Starting IDS System..."

sudo /home/akramov/venv/bin/python /home/akramov/Chellange/detector.py &
sudo /home/akramov/venv/bin/python /home/akramov/Chellange/arp_detector.py &
/home/akramov/venv/bin/python /home/akramov/Chellange/dashboard.py &

echo "[*] All services started."
echo "[*] Dashboard: http://127.0.0.1:5000"

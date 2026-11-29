#!/bin/bash
# R401 — interval 20s, jitter 20%, duration 120s
# Mock server phải đang chạy trên Kali: sudo python3 mock_gdrive.py
timeout 120 python3 ~/implant_r401.py

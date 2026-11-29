# Scripts — SOC Detection Lab

## Scan (chạy trên Kali 192.168.56.30)
- scan_r101.sh — nmap -sV -Pn -p 1-1024
- scan_r102.sh — nmap -sT -Pn -p 1-65535 --max-rate 100
- scan_r103.sh — nmap -sS -T2 (miss, rule không bắt được)
- scan_r104.sh — nmap -sU --top-ports 100
- scan_r105.sh — nmap -A -Pn -p 22,80,443

## Brute Force SSH (chạy trên Kali 192.168.56.30)
- brute_r201.sh — 20 dòng đầu, thất bại
- brute_r202.sh — dòng 21-50, thất bại
- brute_r203.sh — 50 dòng random (shuf), thành công ngẫu nhiên
- brute_r204.sh — 86 dòng bỏ 'victim', thất bại
- brute_r205.sh — 10 sai + victim ở cuối, thành công

## HTTP GET Beaconing (chạy trên Victim 192.168.56.20)
- implant_r301.py — interval 10s, no jitter
- implant_r302.py — interval 15s, no jitter
- implant_r303.py — interval 20s, no jitter
- implant_r304.py — interval 10s, jitter ±3s
- implant_r305.py — interval 30s, no jitter
- server_t1_httpbeacon.py — C2 server chạy trên Kali port 8080

## C2 Googleapis Beacon (chạy trên Victim 192.168.56.20)
- implant_r401.py — interval 20s, jitter 20%, duration 120s
- implant_r402.py — interval 30s, jitter 20%, duration 180s
- implant_r403.py — interval 45s, jitter 20%, duration 270s
- implant_r404.py — interval 20s, jitter 40%, duration 120s
- implant_r405.py — interval 60s, jitter 20%, duration 360s
- implant_gdrive_original.py — implant gốc đầy đủ (có exec command)
- mock_gdrive_server.py — mock googleapis server chạy trên Kali port 443
- c2gapis_r401-405.sh — wrapper script cho từng run

## Wordlists (dùng cho brute force)
../wordlists/pass_full_88lines.txt  — full wordlist (87 dòng + 1 thiếu newline)
../wordlists/pass_r6_20lines.txt    — 20 dòng đầu
../wordlists/pass_r7_30lines.txt    — dòng 21-50
../wordlists/pass_r8_note.txt       — note: random shuf, không reproduce được
../wordlists/pass_r9_86lines.txt    — 87 dòng bỏ 'victim'
../wordlists/pass_r10_10lines.txt   — 10 sai + victim (11 dòng)

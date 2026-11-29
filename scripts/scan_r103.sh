#!/bin/bash
# R103 — nmap -sS -Pn -p 22,80,443,3306,8080 -T2 (miss, rule không bắt được)
nmap -sS -Pn -p 22,80,443,3306,8080 -T2 192.168.56.20

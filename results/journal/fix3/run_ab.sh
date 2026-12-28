#!/bin/bash
# Interleaved before/after timing (old code = commit 1c248b6 worktree; new = working tree).
A=/home/claude/fix3/ab; mkdir -p $A
C="~0x200000200000000"
until grep -q ALLDONE /home/claude/fix3/after/progress.txt; do sleep 10; done
for r in 1 2 3; do
  for v in old new; do
    D=$([ $v = old ] && echo /home/claude/old_code || echo /home/claude/adaptive-iot-blockchain)
    cd $D
    taskset -c 1 python3 bench/bench_gateway_emul.py normal_${v}_$r > $A/e17_normal_${v}_$r.log 2>&1
    OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_gateway_emul.py constrained_${v}_$r > $A/e17_constrained_${v}_$r.log 2>&1
    taskset -c 1 python3 bench/bench_vss.py normal_${v}_$r > /dev/null 2>&1
    OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_vss.py constrained_${v}_$r > /dev/null 2>&1
    cp results/journal/e17_gateway_*_${v}_$r.json results/journal/e19_vss_*_${v}_$r.json $A/
  done
done
cd /home/claude/adaptive-iot-blockchain && python3 bench/bench_mask_ab.py $A/mask_ab.jsonl 5 > $A/mask_ab.log 2>&1
echo DONE > $A/DONE

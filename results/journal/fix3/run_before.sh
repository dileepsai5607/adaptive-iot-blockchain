#!/bin/bash
# "Before" measurements on the pre-fix code (commit 1c248b6), same settings as the paper.
cd /home/claude/old_code
B=/home/claude/fix3/before
C="~0x200000200000000"
taskset -c 1 python3 bench/bench_vss.py normal > $B/e19_normal.log 2>&1
OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_vss.py constrained > $B/e19_constrained.log 2>&1
cp results/journal/e19_vss_normal.json results/journal/e19_vss_constrained.json $B/
taskset -c 1 python3 bench/bench_gateway_emul.py normal > $B/e17_normal.log 2>&1
OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_gateway_emul.py constrained > $B/e17_constrained.log 2>&1
cp results/journal/e17_gateway_normal.json results/journal/e17_gateway_constrained.json $B/
CODE_ROOT=/home/claude/old_code python3 /home/claude/adaptive-iot-blockchain/tests/test_3pc_outputs.py $B/3pc_outputs.json > $B/3pc_outputs.log 2>&1
python3 bench/bench_payload.py --n 256 --sizes 16,256,4096 --reps 3 --out $B/payload_3pc.jsonl > $B/payload_3pc.log 2>&1
echo DONE > $B/DONE

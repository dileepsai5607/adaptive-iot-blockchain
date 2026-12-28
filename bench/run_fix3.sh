#!/bin/bash
# Fix 3 (entry proof of knowledge; 3PC reveals ok and v AND ok): reruns, same settings as the paper.
cd "$(dirname "$0")/.."
A=${AFTER:-/home/claude/fix3/after}; mkdir -p $A
L=$A/progress.txt
C="~0x200000200000000"
export KEYED_MODE=full
run() { echo "=== $1 start $(date -Is)" >> $L; shift; "$@"; echo "=== done rc=$? $(date -Is)" >> $L; }
run E19n bash -c "taskset -c 1 python3 bench/bench_vss.py normal > $A/e19_normal.log 2>&1"
run E19c bash -c "OPENSSL_ia32cap='$C' taskset -c 1 python3 bench/bench_vss.py constrained > $A/e19_constrained.log 2>&1"
run E17n bash -c "taskset -c 1 python3 bench/bench_gateway_emul.py normal > $A/e17_normal.log 2>&1"
run E17c bash -c "OPENSSL_ia32cap='$C' taskset -c 1 python3 bench/bench_gateway_emul.py constrained > $A/e17_constrained.log 2>&1"
cp results/journal/e19_vss_normal.json results/journal/e19_vss_constrained.json results/journal/e17_gateway_normal.json results/journal/e17_gateway_constrained.json $A/
run PAY python3 bench/bench_payload.py --n 256 --sizes 16,256,4096 --reps 3 --out $A/payload_3pc.jsonl > $A/payload_3pc.log 2>&1
run E12 env TRIALS=100 python3 bench/bench_collusion.py > $A/e12.log 2>&1
cp results/e12_collusion.json $A/
run E15 env N_HONEST=2000 TRIALS=100 python3 bench/bench_writecheck.py > $A/e15.log 2>&1
cp results/journal/e15_writecheck_keyed.json $A/
run E27 env TRIALS=50 python3 bench/bench_ablation.py > $A/e27.log 2>&1
cp results/journal/e27_ablation.json $A/
run E21 python3 bench/bench_separate_nodes.py > $A/e21.log 2>&1
cp results/journal/e21_separate_nodes.json $A/
run E3E5 python3 bench/bench_security_gas.py > $A/e3e5.log 2>&1
cp results/e3_e5_v2.json $A/
echo ALLDONE >> $L

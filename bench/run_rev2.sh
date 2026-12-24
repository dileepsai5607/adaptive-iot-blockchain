#!/bin/bash
# Journal revision 2: rerun of the security experiments under the revised release policy and
# delivery window, with the full-tag 3PC check, plus the new experiments (E26-E28).
cd "$(dirname "$0")/.."  # run from bench/
L=results/journal/rev2_logs
export KEYED_MODE=full
run() { echo "=== $1 start $(date -Is)" >> $L/progress.txt; shift; "$@"; echo "=== done rc=$? $(date -Is)" >> $L/progress.txt; }
run E15 env N_HONEST=2000 TRIALS=100 python3 bench/bench_writecheck.py > $L/e15.log 2>&1
run E12 env TRIALS=100 python3 bench/bench_collusion.py > $L/e12.log 2>&1
run E11 env TRIALS=100 python3 bench/bench_krsfault.py > $L/e11.log 2>&1
run E26 env RECORDS=48 python3 bench/bench_aborts.py > $L/e26.log 2>&1
run E27 env TRIALS=50 python3 bench/bench_ablation.py > $L/e27.log 2>&1
run E28 env RECORDS=200 python3 bench/bench_delivery_delay.py > $L/e28.log 2>&1
run E21 python3 bench/bench_separate_nodes.py > $L/e21.log 2>&1
run E20 python3 bench/bench_sampling.py > $L/e20.log 2>&1
run E19 python3 bench/bench_vss.py > $L/e19.log 2>&1
run E3E5 python3 bench/bench_security_gas.py > $L/e3e5.log 2>&1
run E22 env RETH_PORT=8591 RETH_OUT=journal/e22_reth.json python3 bench/bench_reth.py > $L/e22.log 2>&1
echo ALLDONE >> $L/progress.txt

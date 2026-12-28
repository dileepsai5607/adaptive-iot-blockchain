# Fix 3: entry proof of knowledge + masked 3PC output (before/after report)

**Code:** branch `journal_v2`, commit `108d1617ec0207d21a88c7cebd286d89749fb90c`
**Old code saved as:** branch `backup/rev2-before-entry-proof` (commit `1c248b6`)

**Machine:** 2 vCPU Intel Xeon @ 2.10 GHz, 7 GB RAM, Linux 6.18.44, Python 3.13.18, MP-SPDZ 0.4.4 (malicious-rep-bin), Anvil (Foundry) for the security tests. Same setup as the paper. The "constrained" setting is one core (`taskset -c 1`) with AES-NI turned off (`OPENSSL_ia32cap="~0x200000200000000"`).

## What changed
1. **Proof for each bundle entry.** Each entry now carries a Schnorr proof that the gateway knows e for E = eG. The proof is bound to E, the record ID, the commitment, the node index and the ciphertext. A node checks it before it applies its secret key. Without a valid proof, the node treats the entry as bad and publishes nothing derived from its key. Entry size goes from 114 to 178 B, and the bundle from 342 to 534 B.
2. **3PC output.** `gcm_full`, `ascon_loop`, `ascon_var` and `ascon_tag` now reveal only `ok` and `v AND ok`. `gcm_tag` (GCM-opt) reveals H and M ANDed with `ok`, so it reveals zeros on ABORT.

## Results (old code → new code)

| Test | Old code | New code |
|---|---|---|
| 1. `share_delivery.py` self-test | ok (bundle 342 B) | ok (bundle 534 B, key-leak checks included) |
| 1. Smoke tests (release policy, delivery sampling) | pass | pass |
| 2a. Copy honest E, garbage ciphertext (100 trials) | **100/100 key recovered**, honest record decrypted | 0/100; attacker record quarantined 100/100 |
| 2b. Same ID/commitment/E/proof, changed ciphertext (100) | **100/100 key recovered** (old code has no proof) | 0/100; proof fails, no secret published |
| 2c. Whole entry replayed under another record ID (100) | **100/100 key recovered** | 0/100; attacker record quarantined 100/100 |
| Complaint secrets published, a/b/c | 800 / 400 / 800 | 0 / 0 / 0 |
| 3. Bundle size | 342 B | 534 B |
| 3. Deal (median ms, normal / constrained) | 0.159 / 0.160 | 0.161 / 0.163 |
| 3. Bundle build | 0.244 / 0.255 | 0.391 / 0.407 |
| 3. Node opens own entry | 0.046 / 0.048 | 0.135 / 0.142 |
| 3. Complaint / complaint check | 0.174 / 0.323 | 0.265 / 0.418 |
| 3. Gateway total per record, AES-GCM (normal / constrained) | 0.591 / 0.706 ms | 0.799 / 0.908 ms |
| 3. Gateway total, ASCON-128 | 0.492 / 0.500 ms | 0.701 / 0.695 ms |
| 3. Gateway total, AES+Mask | 0.508 / 0.511 ms | 0.712 / 0.704 ms |
| 3. Gateway total, None | 0.033 / 0.034 ms | 0.037 / 0.041 ms |
| 3. Gateway total, AES+PHE | 26.8 / 33.2 ms | 28.0 / 35.1 ms |
| 3. Keyless check per node and record (mean) | 0.98 ms | 1.31 ms |
| 4. Collusion (E12, C1–C9) | C1, C2, C5–C7 quarantined 100%; C3 0; C4 0 accepted; C8 0 false accusations; C9 never released | identical |
| 4. M7 (withheld + other key), M8 (garbled entry) | flagged 100% | flagged 100% |
| 4. D1 (ablation E27) | W in A3 | identical |
| 5. 2,000 honest records | 0 flagged | **0 flagged** (0 keyless, 0 keyed; 1,476 keyed checks) |
| 6. Correct record | PASS (ok=1, v=1) | PASS (ok=1, v=1) |
| 6. Wrong key | FAIL (ok=1, v=0) | FAIL (ok=1, v=0) |
| 6. Modified ciphertext | FAIL (ok=1, v=0) | FAIL (ok=1, v=0) |
| 6. Wrong share | ABORT, but **v=1 revealed**; GCM-opt revealed nonzero H, M | **ABORT with v=0**; GCM-opt reveals zeros |
| 6. 3PC data per batch of 8 (GCM full) | 5.40269 MB, 558 rounds | 5.40278 MB, 559 rounds |
| 6. 3PC data per batch of 8 (ASCON) | 7.01528 MB, 579 rounds | 7.01538 MB, 580 rounds |
| 6. 3PC data per batch of 8 (GCM-opt) | 1.99847 MB, 464 rounds | 2.01081 MB, 465 rounds |
| 6. 3PC time, interleaved A/B (n=256, 16/256/4096 B) | — | −6% to +7% across 9 cases, within run-to-run noise |
| Other security tests (E3/E5, 22 cases) and gas | — | identical, gas unchanged (e.g. logDecision 131,713) |
| Separate nodes (E21) | — | 242 keyed passes, nodes agree, 100 reads OK, 4 attacks flagged 100% |

Gateway and VSS times are medians of 3 interleaved old/new runs (2,000 records each). The 3PC A/B runs alternate the old (`*_v0.mpc`) and new circuits, 5 repetitions each.

**7. End-to-end latency on Reth: not rerun.** The gateway adds about 0.2 ms per encrypted record, against an end-to-end write of 1–2 s on Reth (block time dominates). Chain transactions and gas did not change, so the Reth result is unaffected.

No attack succeeded on the new code, and no honest record was flagged.

## Commands
```bash
git checkout journal_v2   # 108d161
export KEYED_MODE=full; C="~0x200000200000000"
python3 src/share_delivery.py                                   # 1. self-test
python3 tests/smoke_release_policy.py; python3 tests/smoke_delivery_sampling.py
git worktree add ../old_code 1c248b6                            # old code
CODE_ROOT=../old_code TRIALS=100 python3 tests/attack_key_leak.py   # 2. old code
CODE_ROOT=.           TRIALS=100 python3 tests/attack_key_leak.py   # 2. new code
taskset -c 1 python3 bench/bench_vss.py normal                  # 3.
OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_vss.py constrained
taskset -c 1 python3 bench/bench_gateway_emul.py normal         # 3. gateway time
OPENSSL_ia32cap="$C" taskset -c 1 python3 bench/bench_gateway_emul.py constrained
TRIALS=100 python3 bench/bench_collusion.py                     # 4. E12
N_HONEST=2000 TRIALS=100 python3 bench/bench_writecheck.py      # 4./5. E15: M7, M8 + 2,000 honest
TRIALS=50 python3 bench/bench_ablation.py                       # 4. E27 (D1)
python3 bench/bench_separate_nodes.py                           # E21
python3 bench/bench_security_gas.py                             # E3/E5
python3 tests/test_3pc_outputs.py                               # 6. four cases, all circuits
python3 bench/bench_payload.py --n 256 --sizes 16,256,4096 --reps 3   # 6. 3PC sweep
python3 bench/bench_mask_ab.py                                  # 6. interleaved old/new circuits
# Wrappers: bench/run_fix3.sh (after), results/journal/fix3/run_before.sh, results/journal/fix3/run_ab.sh
```

## Raw result files
- `results/journal/fix3/before/`: old code (attack_old.json, 3pc_outputs.json, gateway, VSS, self-test)
- `results/journal/fix3/after/`: new code (attack_new.json, 3pc_outputs.json, E12, E15, E21, E27, E3/E5, gateway, VSS, payload sweep, smoke and self-test logs)
- `results/journal/fix3/ab/`: interleaved old/new runs and the summary CSVs

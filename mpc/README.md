# 3-party conformance check (journal_v2)

`gcm_tag.mpc` lets the three KRS nodes check that a record's AES-256-GCM ciphertext and tag were produced
under the key they jointly hold, without reconstructing the key. Each node inputs its Shamir share of the
key (degree 1 over Z_n, n = secp256k1 order). The computation checks the three shares are collinear
(a node that lies makes the batch abort instead of accusing the gateway), reconstructs the key inside the
computation, and reveals only the GCM hash key AES_K(0) and the tag mask AES_K(J0). Each node then
recomputes GHASH over the public header and ciphertext and compares the tag.

```
# MP-SPDZ 0.4.4 binary release in $MPSPDZ (default /home/claude/tools/dl_mpspdz/mp-spdz-0.4.4)
cp mpc/gcm_tag.mpc $MPSPDZ/Programs/Source/
cd $MPSPDZ && Scripts/setup-ssl.sh 3          # once
python3 mpc/gcm_driver.py 1024 --protocol malicious-rep-bin --adder ripple --bad wrongkey,cipher
```

`--bad` corrupts every second record (wrong encryption key, or a body that is not AES-GCM under the key);
`--lie P` makes node P input a wrong share; `--protocol` selects the MP-SPDZ protocol
(`replicated-bin`: semi-honest; `malicious-rep-bin`, `ps-rep-bin`: malicious, honest majority).
Results: `results/journal/e13_mpc_gcm_gonogo.json`.

## Building on ARM (Apple silicon VM, Raspberry Pi)

The MP-SPDZ binary release is x86-64 only. On aarch64, build from the release's source with dependencies
from conda-forge (OpenSSL 4 breaks Boost 1.85's Asio, so pin OpenSSL 3):
```
micromamba create -p $HOME/mpc/env -c conda-forge gmp libsodium boost-cpp "openssl=3.*" gxx_linux-aarch64=12 make
cat > CONFIG.mine <<EOF2
CXX = $HOME/mpc/env/bin/aarch64-conda-linux-gnu-g++
ERROR =
USE_LIBOTE2 = 0
MY_CFLAGS = -I$HOME/mpc/env/include
MY_LDLIBS = -L$HOME/mpc/env/lib -Wl,-rpath,$HOME/mpc/env/lib
EOF2
PATH=$HOME/mpc/env/bin:$PATH make -j4 replicated-bin-party.x malicious-rep-bin-party.x
```
Results on an Apple-silicon Linux VM: `results/journal/e13_mpc_gcm_pc_aarch64.json`.

## ASCON-AEAD128 check

`ascon_tag.mpc` computes the ASCON-AEAD128 tag inside the 3-party computation (initialisation,
associated data, ciphertext absorption, finalisation; 5 ANDs per S-box column) and reveals one bit per
record: whether it matches the stored tag. `ascon_ref.py` is a word-for-word Python model of the
circuit, validated against the official C implementation. All records in a batch must have the same
associated-data and payload lengths (group records by length).
```
python3 mpc/ascon_driver.py 1024 --ad 96 --payload 256 --protocol malicious-rep-bin --bad wrongkey,cipher
```
Results: `results/journal/e14_mpc_ascon.json`.

## Phase A: Pedersen-verified key shares

`src/pedersen_vss.py` replaces plain Shamir sharing: the gateway commits to the record key in the
header (C0 = K*G + r0*H, C1 = a*G + r1*H on secp256k1) and signs every share it deposits; each KRS
node checks its share against the commitments on deposit. A share off the committed line is caught at
write time, and the reader identifies a faulty node from its share alone. Results of the write-time,
faulty-node, collusion and full security benchmarks with Phase A: `results/journal/phaseA/`.

## Full-tag checks (journal revision 2)

`gcm_full.mpc` keeps the GHASH key and tag mask secret-shared: it computes GHASH by Horner's rule with
Karatsuba multiplication in GF(2^128) (2,187 AND gates per block, AND depth 1) and compares the tag inside
the computation, revealing two bits per record (inputs consistent, tag valid). Blocks are right-aligned
(leading zero blocks do not change GHASH), so records of different lengths share one program.
`ascon_loop.mpc` is `ascon_var.mpc` with the block slots in a run-time loop over secret-shared memory, so
payloads of several kilobytes compile in seconds. Both are used by `src/conformance_mpc.py`
(`check_gcm_full`, `check_ascon_loop`; `KEYED_MODE=full`, the default) and validated against AES-GCM and the
reference ASCON implementation. `gcm_tag.mpc` (reveals the hash key and mask; `KEYED_MODE=opt`) is kept
as a baseline. The clear GHASH of the baseline uses `lib/libghash.so`:
```
gcc -O3 -march=native -shared -fPIC -o lib/libghash.so lib/src/ghash.c
```
Results: `results/journal/e24_payload.jsonl` (16 B to 4 KB, full vs. opt vs. centralized),
`results/journal/e25_mpc_network_full.jsonl` (emulated networks).

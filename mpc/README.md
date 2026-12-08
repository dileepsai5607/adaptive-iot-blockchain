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

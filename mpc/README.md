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

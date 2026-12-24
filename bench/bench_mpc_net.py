"""E16: keyed write-time check (3-party AES-GCM and ASCON tag checks) over emulated networks.
Each party-to-party link passes through a Toxiproxy proxy with added round-trip latency and a
bandwidth cap per direction. Profiles: LAN (1 Gbit/s, 1 ms RTT), campus (100 Mbit/s, 10 ms RTT),
WAN (50 Mbit/s, 50 ms RTT). Reports time per batch, records/s and data per record."""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import conformance_mpc as cmpc  # noqa: E402
import crypto_modes as cm  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

TOXI = os.environ.get("TOXI", "/home/claude/tools/dl_toxi/toxiproxy-server")
API = "http://127.0.0.1:8474"
PROFILES = {"lan": (125_000, 1), "campus": (12_500, 10), "wan": (6_250, 50)}   # KB/s, RTT ms
BATCHES = [int(x) for x in os.environ.get("BATCHES", "64,256,1024").split(",")]
REPS = int(os.environ.get("REPS", 3))
FAMS = os.environ.get("FAMS", "gcm,ascon").split(",")
OUTFILE = os.environ.get("OUTFILE", "e16_mpc_network")
LISTEN, PROXY = 15000, 20000
_op = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json"})
    with _op.open(req, timeout=10) as r:
        return r.read()


def setup_proxies(kbps, rtt):
    for k in range(3):
        try:
            api("DELETE", f"/proxies/p{k}")
        except Exception:
            pass
        api("POST", "/proxies", {"name": f"p{k}", "listen": f"127.0.0.1:{PROXY + k}",
                                 "upstream": f"127.0.0.1:{LISTEN + k}", "enabled": True})
        api("POST", f"/proxies/p{k}/toxics", {"name": "lat", "type": "latency", "stream": "downstream",
                                              "attributes": {"latency": rtt, "jitter": 0}})
        for stream in ("upstream", "downstream"):
            api("POST", f"/proxies/p{k}/toxics", {"name": f"bw_{stream}", "type": "bandwidth", "stream": stream,
                                                  "attributes": {"rate": kbps}})


def ip_files():
    files = []
    for p in range(3):
        fn = os.path.join(cmpc.MPSPDZ, f"Player-Data/ipnet-P{p}")
        with open(fn, "w") as f:
            for k in range(3):
                f.write(f"127.0.0.1:{LISTEN + k if k == p else PROXY + k}\n")
        files.append(fn)
    return files


def gcm_items(n):
    out = []
    for _ in range(n):
        k = secrets.randbelow(cmpc.NMOD)
        key, iv, aad = k.to_bytes(32, "big"), secrets.token_bytes(12), secrets.token_bytes(32)
        out.append({"y": [(k + 5 * j) % cmpc.NMOD for j in (1, 2, 3)], "iv": iv, "aad": aad,
                    "ct": AESGCM(key).encrypt(iv, secrets.token_bytes(256), aad)})
    return out


def ascon_items(n):
    out = []
    for _ in range(n):
        k = secrets.randbelow(cmpc.NMOD)
        key, nonce, aad = k.to_bytes(32, "big"), secrets.token_bytes(16), secrets.token_bytes(32)
        out.append({"y": [(k + 5 * j) % cmpc.NMOD for j in (1, 2, 3)], "nonce": nonce, "aad": aad,
                    "ct": cm.ascon_encrypt(key[:16], nonce, aad, secrets.token_bytes(256))})
    return out


def main():
    srv = subprocess.Popen([TOXI, "-host", "127.0.0.1", "-port", "8474"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    res = []
    try:
        cmpc.NET_IPFILES = ip_files()
        for prof, (kbps, rtt) in PROFILES.items():
            setup_proxies(kbps, rtt)
            for fam, gen, fn in [x for x in (("gcm", gcm_items, cmpc.check_gcm), ("ascon", ascon_items, cmpc.check_ascon),
                                             ("gcm_full", gcm_items, cmpc.check_gcm_full),
                                             ("ascon_loop", ascon_items, cmpc.check_ascon_loop))
                                 if x[0] in FAMS]:
                for n in BATCHES:
                    for rep in range(REPS):
                        items = gen(n)
                        t0 = time.perf_counter()
                        v, st = fn(items)
                        wall = time.perf_counter() - t0
                        assert v.count("pass") == n, v[:5]
                        row = {"profile": prof, "kbps": kbps, "rtt_ms": rtt, "family": fam, "n": n, "rep": rep,
                               "mpc_time_s": st["time_s"], "wall_s": wall, "MB": st["MB"], "rounds": st["rounds"],
                               "records_per_s": n / st["time_s"], "KB_per_record": 1e3 * st["MB"] / n}
                        res.append(row)
                        print(json.dumps(row), flush=True)
                        with open(os.path.join(ROOT, "results", "journal", OUTFILE + ".jsonl"), "a") as f:
                            f.write(json.dumps(row) + "\n")
    finally:
        srv.kill()
        cmpc.NET_IPFILES = None
    with open(os.path.join(ROOT, "results", "journal", OUTFILE + ".json"), "w") as f:
        json.dump({"protocol": cmpc.PROTOCOL, "payload_bytes": 256, "aad_bytes": 32, "runs": res}, f, indent=1)


if __name__ == "__main__":
    main()

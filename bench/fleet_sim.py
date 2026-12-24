"""E18: trace-driven fleet simulation of the keyed (MPC) write check.

Batch MPC server fed by measured batch times (e16_mpc_network.jsonl, -b 100000).
One attacker device sends one misdeclared record per minute; detection is the
completion of the first sampled bad record.  Writes results/journal/fleet/fleet_sim.csv.
"""
import json, collections, pathlib
import numpy as np, pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]
import os
MODE = os.environ.get("KEYED_MODE", "full")      # 'full': tag inside the 3PC (e25); 'opt': earlier design (e16)
NETFILE = {"full": "e25_mpc_network_full.jsonl", "opt": "e16_mpc_network.jsonl"}[MODE]
FAM = {"gcm_full": "gcm", "ascon_loop": "ascon", "gcm": "gcm", "ascon": "ascon"}
d = collections.defaultdict(list)
for l in open(ROOT / "results/journal" / NETFILE):
    r = json.loads(l); d[(r["profile"], FAM[r["family"]], r["n"])].append(r["mpc_time_s"])
T_MEAS = {}
for (p, f, n), v in d.items():
    T_MEAS.setdefault(p, {}).setdefault(f, {})[n] = round(sum(v) / len(v), 3)

B = 1024
MIX_CLASS = {"H": 0.2, "M": 0.3, "L": 0.5}
W = {"H": 4, "M": 2, "L": 1}
P_GCM = 0.5
REC_PER_DEV = 1 / 60


def t_fam(prof, fam, n):
    if n <= 0: return 0.0
    pts = T_MEAS[prof][fam]; xs = np.array(sorted(pts)); ys = np.array([pts[x] for x in xs])
    full, rest = divmod(int(n), B)
    t = full * ys[-1]
    if rest: t += float(np.interp(max(rest, 64), xs, ys))
    return t


def capacity(prof):
    return 2 * B / (t_fam(prof, "gcm", B) + t_fam(prof, "ascon", B))


def sim_queue(lam, prof, seed, T=3600.0, warm=600.0):
    rng = np.random.default_rng(seed)
    n = rng.poisson(lam * (T + warm)); arr = np.sort(rng.uniform(0, T + warm, n)); g = rng.random(n) < P_GCM
    done = np.empty(n); i = 0; free = 0.0
    while i < n:
        start = max(free, arr[i]); j = min(np.searchsorted(arr, start, side="right"), i + 2 * B)
        ng = int(g[i:j].sum()); end = start + t_fam(prof, "gcm", ng) + t_fam(prof, "ascon", (j - i) - ng)
        done[i:j] = end; free = end; i = j
    keep = arr > warm
    soj = (done - arr)[keep]; a = arr[keep]
    q1 = soj[a < warm + T / 4].mean(); q4 = soj[a > warm + 3 * T / 4].mean()
    return soj, q4 / q1


def policy_p(policy, q, cls):
    if policy == "all": return 1.0
    if policy == "uniform": return q
    s = q / sum(MIX_CLASS[c] * W[c] for c in MIX_CLASS)
    return min(1.0, s * W[cls])


def main():
    rows = []; SEEDS = 20; DRAWS = 500
    for prof in ["lan", "campus", "wan"]:
        cap = capacity(prof)
        for D in [1000, 10000, 50000]:
            Lam = D * REC_PER_DEV
            for q in [1.0, 0.1, 0.01]:
                lam = Lam * q; rho = lam / cap; stable = rho < 0.95; pool = []
                if stable:
                    growth = []
                    for s in range(SEEDS):
                        soj, gr = sim_queue(lam, prof, seed=1000 * s + D + int(q * 1000)); pool.append(soj); growth.append(gr)
                    pool = np.concatenate(pool); stable = np.median(growth) < 1.5
                pols = [("all", 1.0)] if q == 1.0 else [("uniform", q), ("sensitivity", q)]
                for pol, qq in pols:
                    for att in ["H", "L"]:
                        p = policy_p(pol, qq, att)
                        r = dict(profile=prof, devices=D, arrival_rec_s=round(Lam, 1), capacity_rec_s=round(cap, 1),
                                 policy=pol, q=qq, attacker_class=att, p_check=round(p, 4), load_rho=round(rho, 3),
                                 stable=bool(stable))
                        if stable:
                            rng = np.random.default_rng(7 + D + int(1000 * qq) + (att == "H"))
                            K = rng.geometric(p, SEEDS * DRAWS); S = rng.choice(pool, SEEDS * DRAWS)
                            delay = (K - 1) * 60.0 + S; bad = np.floor(delay / 60.0) + 1
                            r.update(wait_p50_s=round(float(np.median(pool)), 2), wait_p95_s=round(float(np.percentile(pool, 95)), 2),
                                     verified_fraction=qq, detect_delay_med_s=round(float(np.median(delay)), 1),
                                     detect_delay_p95_s=round(float(np.percentile(delay, 95)), 1),
                                     bad_before_detect_med=float(np.median(bad)), bad_before_detect_p95=float(np.percentile(bad, 95)))
                        else:
                            r.update(wait_p50_s=np.inf, wait_p95_s=np.inf, verified_fraction=round(min(1, cap / Lam * 0.95), 4),
                                     detect_delay_med_s=np.nan, detect_delay_p95_s=np.nan,
                                     bad_before_detect_med=np.nan, bad_before_detect_p95=np.nan)
                        rows.append(r)
    out = ROOT / "results/journal/fleet" / ("fleet_sim.csv" if MODE == "full" else "fleet_sim_opt.csv")
    pd.DataFrame(rows).to_csv(out, index=False)
    print("wrote", out)


if __name__ == "__main__":
    main()

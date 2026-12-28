"""End-to-end framework: edge gateway write path, threshold key-release service (KRS),
and the retrieval client with blockchain-backed access control, integrity verification
and conformance checking (Algorithm 1 and Section V)."""
import base64
import hmac
import hashlib
import json
import os
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_modes as cm
import pedersen_vss as vss
import share_delivery as sd
import edge
import threshold as th
from chain import Chain, Contract, keccak_sig, load_artifacts

ROLE = {"Doctor": 1, "Nurse": 2, "Admin": 3, "Analyst": 4, "Operator": 5}
ROLE_READ = {
    "Doctor": ["icu_monitor", "wearable_daily"],
    "Nurse": ["icu_monitor"],
    "Admin": list(edge.PROFILES),
    "Analyst": ["smart_meter", "wearable_daily", "env_sensor", "traffic_counter"],
    "Operator": ["industrial_plc", "cctv_frame", "traffic_counter", "env_sensor"],
}
# Non-conformance reason codes
NC_HEADER, NC_AEAD, NC_KEY, NC_FORMAT, NC_SHARE = 1, 2, 3, 4, 5
NC_TAMPER = 6          # stored object missing or not the anchored one: blames storage, not the gateway
NC_UNDELIVERED = 7     # no bundle matching the anchored digest reached the node within the delivery window
AWAIT = "await"        # keyless check waiting for the delivery bundle (no vote, no release)
SAMPLE_TAG = b"AdaptiveTrust/audit-sample/v1"


def b32(s: str) -> bytes:
    return hashlib.sha256(s.encode()).digest()


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def key_commit(data_id: bytes, dek: bytes) -> str:
    return sha256(b"kc|", data_id, dek).hex()


def deposit_msg(data_id: bytes, vc: bytes, i: int, y: int, z: int) -> bytes:
    """What the gateway signs when it deposits share i: a node can later show the signed share
    as evidence that the gateway dealt an inconsistent share."""
    return b"deposit|" + data_id + vc + bytes([i]) + y.to_bytes(32, "big") + z.to_bytes(32, "big")


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class Timer:
    def __init__(self):
        self.t = {}

    def run(self, name, fn, *a, **k):
        t0 = time.perf_counter()
        r = fn(*a, **k)
        self.t[name] = self.t.get(name, 0.0) + (time.perf_counter() - t0) * 1000
        return r


# --------------------------------------------------------------------------
class Deployment:
    """Deploys AdaptiveTrust and configures policy, devices, users and KRS nodes."""

    def __init__(self, chain_url, n_krs=3, t_krs=2, chain=None):
        self.chain = chain or Chain(chain_url)
        self.art = load_artifacts()
        acc = self.chain.accounts
        assert len(acc) >= 19, "need >= 19 unlocked accounts"
        self.owner = acc[0]
        self.edge_accounts = acc[1:9]
        self.krs_accounts = [acc[9], acc[17], acc[18]][:n_krs]
        self.user_accounts = acc[10:17]
        self.n_krs, self.t_krs = n_krs, t_krs
        addr, rc = self.chain.deploy(self.owner, self.art["AdaptiveTrust"]["bin"])
        self.deploy_gas = int(rc["gasUsed"], 16)
        self.c = Contract(self.chain, addr, self.art["AdaptiveTrust"]["hashes"])
        self.topics = {name: keccak_sig(sig) for name, sig in {
            "PolicyValidated": "PolicyValidated(bytes32,uint8,uint8)",
            "PolicyRejected": "PolicyRejected(bytes32,uint8,uint8,uint8)",
            "DecisionLogged": "DecisionLogged(bytes32,bytes32,bytes32,bytes32)",
            "AccessGranted": "AccessGranted(bytes32,address,uint256)",
            "AccessDenied": "AccessDenied(bytes32,address,uint8)",
            "TamperDetected": "TamperDetected(bytes32,address,bytes32)",
            "RecordFlagged": "RecordFlagged(bytes32,uint8)",
            "KeyedCheckAborted": "KeyedCheckAborted(bytes32,address)",
        }.items()}
        self.admin_gas = {}

    @classmethod
    def attach(cls, chain_url, address, n_krs=3, t_krs=2):
        """Connect to an already deployed contract (used by a KRS node running in its own process)."""
        self = cls.__new__(cls)
        self.chain = Chain(chain_url)
        self.art = load_artifacts()
        acc = self.chain.accounts
        self.owner = acc[0]
        self.edge_accounts = acc[1:9]
        self.krs_accounts = [acc[9], acc[17], acc[18]][:n_krs]
        self.user_accounts = acc[10:17]
        self.n_krs, self.t_krs = n_krs, t_krs
        self.c = Contract(self.chain, address, self.art["AdaptiveTrust"]["hashes"])
        self.topics = {name: keccak_sig(sig) for name, sig in {
            "DecisionLogged": "DecisionLogged(bytes32,bytes32,bytes32,bytes32)",
            "AccessGranted": "AccessGranted(bytes32,address,uint256)",
            "RecordFlagged": "RecordFlagged(bytes32,uint8)",
        }.items()}
        self.admin_gas = {}
        return self

    def _tx(self, fn, *a):
        rc = self.c.tx(self.owner, fn, *a)
        assert int(rc["status"], 16) == 1, (fn, rc)
        self.admin_gas.setdefault(fn, int(rc["gasUsed"], 16))
        return rc

    def configure(self, devices_per_type=10):
        """Policy/device setup, submitted back-to-back and then awaited."""
        calls = [("setEdgeNode", e, True) for e in self.edge_accounts]
        calls += [("setKrsNode", k, True) for k in self.krs_accounts]
        calls += [("setKrsThreshold", self.t_krs)]
        calls += [("setMinClass", b32(d), c) for d, c in edge.MIN_CLASS.items()]
        calls += [("setAllowedModes", c, m) for c, m in edge.ALLOWED.items()]
        calls += [("setRoleCanRead", ROLE[r], b32(t), True) for r, ts in ROLE_READ.items() for t in ts]
        calls += [("registerDevice", b32(f"{d}-{i:02d}"), b32(d)) for d in edge.PROFILES for i in range(devices_per_type)]
        pending = [(c[0], self.chain.submit(self.owner, self.c.address, self.c.data(*c), gas=300_000)) for c in calls]
        for fn, h in pending:
            rc = self.chain.wait(h)
            assert int(rc["status"], 16) == 1, (fn, rc)
            self.admin_gas.setdefault(fn, int(rc["gasUsed"], 16))

    def register_user(self, idx, role):
        addr = self.user_accounts[idx]
        if role:
            self._tx("registerUser", addr, ROLE[role])
        return addr

    def record(self, data_id):
        w = self.c.view("getRecord", data_id)
        return {"H": w[0], "ref": w[1], "dev": w[2], "C": int.from_bytes(w[5], "big"),
                "E": int.from_bytes(w[6], "big"), "exists": w[7][-1] == 1, "status": int.from_bytes(w[8], "big")}


# --------------------------------------------------------------------------
class KRSNode:
    """One key-release node. Holds only its Pedersen-verified share of each data key (sealed under
    its own master key) and its share of the Paillier decryption exponent. It receives its share
    inside the gateway's delivery bundle (encrypted to its delivery key, bundle hash anchored in
    the record header), checks it against the record's commitments, verifies every on-chain grant
    independently and honours each grant once."""

    def __init__(self, idx, account, dep: Deployment, phe_share_fn, storage):
        self.idx, self.acct, self.dep = idx, account, dep
        self.master = AESGCM.generate_key(256)
        self.vault = {}
        self.used = set()
        self.online = True
        self.phe_partial = phe_share_fn
        self.storage = storage   # read access to off-chain storage, for evidence checks
        self.checked = {}        # data_id -> None (passed) or reason code of the write-time check
        self.colluding = False   # test hook: a node colluding with a gateway never votes
        self.enc = sd.NodeKey()  # delivery key: the gateway encrypts this node's shares to it
        self.bundles = {}        # data_id -> delivery bundle as received
        self.dealt = {}          # data_id -> (commitments, SHA-256 of the bundle) received
        self.complaints = {}     # data_id -> this node's proof that its entry is bad
        self.peer_complaints = {}  # data_id -> {node index: complaint verified by this node}

    def receive(self, data_id, vc, bundle):
        """Phase A: take this node's entry from the delivery bundle, decrypt it and check the share
        against the commitments. A bad entry yields a complaint that any peer can verify (the
        decryption secret with a proof of its correctness)."""
        if data_id in self.bundles and self.checked.get(data_id, "unchecked") is None:
            return data_id in self.vault         # already accepted the anchored bundle: ignore others
        self.bundles[data_id] = bundle
        self.dealt[data_id] = (vc, sha256(bundle))
        es = sd.entries(bundle)
        if es is None:
            return False                        # malformed bundle: every node sees it
        entry = es[self.idx - 1]
        yz, _ = sd.open_entry(self.enc, entry, data_id, vc, self.idx)
        feat = getattr(getattr(self, "service", None), "features", {"vss": True, "delivery": True})
        if yz is not None and (not feat["vss"] or vss.verify_share(vc, self.idx, *yz)):
            y, z = yz
            n = os.urandom(12)
            self.vault[data_id] = (self.idx, n + AESGCM(self.master).encrypt(
                n, y.to_bytes(32, "big") + z.to_bytes(32, "big"), data_id))
            return True
        ev = sd.complaint(self.enc, entry, data_id, vc, self.idx)   # None if the entry fails the public check
        if ev is not None:
            self.complaints[data_id] = ev
        return False

    def _share(self, data_id):
        x, blob = self.vault[data_id]
        raw = AESGCM(self.master).decrypt(blob[:12], blob[12:], data_id)
        return x, int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")

    def verify_complaint(self, data_id, from_idx, ev, from_pub):
        """Another node's complaint about its entry in the bundle this node holds. Accepted only if
        the decryption secret is proven correct and the entry then fails to give a share on the
        committed line."""
        bundle, dealt = self.bundles.get(data_id), self.dealt.get(data_id)
        es = sd.entries(bundle) if bundle else None
        if es is None:
            return False
        if not sd.complaint_holds(from_pub, es[from_idx - 1], ev, data_id, dealt[0], from_idx):
            return False
        self.peer_complaints.setdefault(data_id, {})[from_idx] = ev
        return True

    def _check_grant(self, data_id, user, tx_hash):
        rc = self.dep.chain.rpc("eth_getTransactionReceipt", [tx_hash])
        if rc is None or int(rc["status"], 16) != 1 or rc["from"].lower() != user.lower():
            return None
        if (rc.get("to") or "").lower() != self.dep.c.address.lower():
            return None
        for lg in rc["logs"]:
            if lg["topics"][0] == self.dep.topics["AccessGranted"] and lg["topics"][1] == "0x" + data_id.hex() \
                    and lg["topics"][2][-40:].lower() == user[2:].lower():
                return int(lg["data"], 16)
        return None

    def release(self, data_id, user, user_pub, tx_hash, phe_values=None):
        if not self.online:
            return None
        req = self._check_grant(data_id, user, tx_hash)
        if req is None or req in self.used:
            return None
        # A node releases nothing for a record that fails its own keyless check; if the check has
        # not run yet (the request arrived before the node processed the anchor), run it now.
        # Release policy: PASS releases; FAIL quarantines; ABORT or a check that has not completed
        # keeps the record pending and releases nothing (the read triggers one more attempt).
        svc = getattr(self, "service", None)
        if self.checked.get(data_id, "unchecked") in ("unchecked", AWAIT):
            if svc is not None:
                svc.sync(data_id)
            self.write_check(data_id)
        if self.checked[data_id] is not None:
            return None
        if svc is not None and svc.keyed_enabled and self.dep.record(data_id)["E"] != cm.NONE:
            if svc.keyed.get(data_id) is None:            # never attempted: the read triggers it
                svc.keyed_check([data_id], on_read=True)
            if svc.keyed.get(data_id) != "pass":
                return None
        self.used.add(req)
        out = {"idx": self.idx}
        if data_id in self.vault:
            x, y, z = self._share(data_id)
            if getattr(self, "corrupt", False):        # fault injection: a malicious node lies
                y = (y + 1 + int.from_bytes(os.urandom(8), "big")) % vss.N
            out["share"] = (x, cm.wrap_key(user_pub, y.to_bytes(32, "big") + z.to_bytes(32, "big"),
                                           data_id + bytes([x])))
        if phe_values:
            out["phe"] = {k: self.phe_partial(self.idx, int(v, 16)) for k, v in phe_values.items()}
        return out

    def write_check(self, data_id, vote=True):
        res = self._write_check(data_id, vote)
        self.checked[data_id] = res
        return res

    def _write_check(self, data_id, vote=True):
        """Keyless conformance check run by each node as soon as a record is anchored.
        Without the key a node can still confirm that the stored object is the anchored one,
        that its header declares the anchored class and mode, that it carries a key commitment,
        that its framing matches the declared mode, and that its body is not plaintext.
        Each node runs the same deterministic check on the anchored object, so a failure is
        independently verifiable and the node votes directly. Returns None if conformant,
        else the reason code."""
        rec = self.dep.record(data_id)
        try:
            ref, blob = self.storage(data_id)
        except Exception:
            return self._wc_vote(data_id, NC_TAMPER, vote)          # anchored object missing
        if sha256(ref.encode()) != rec["ref"] or sha256(blob, ref.encode()) != rec["H"]:
            return self._wc_vote(data_id, NC_TAMPER, vote)          # stored object is not the anchored one
        try:
            env = json.loads(blob)
            h = env["h"]
            ct = base64.b64decode(env["ct"])
            nonce = bytes.fromhex(env["n"])
        except Exception:
            return self._wc_vote(data_id, NC_FORMAT, vote)
        if h.get("id") != data_id.hex() or h.get("cls") != rec["C"] or h.get("mode") != rec["E"]:
            return self._wc_vote(data_id, NC_HEADER, vote)
        E = rec["E"]
        if E == cm.NONE:
            self.checked[data_id] = None
            return None
        vc, dh = h.get("vc"), h.get("dh")
        feat = getattr(self.service, "features", {"vss": True, "delivery": True})
        if not feat["delivery"]:
            # Ablation: no anchored bundle digest, no relay, no proof-carrying complaints. With VSS a
            # node can still vote on its own share failing the commitment check.
            if feat["vss"] and data_id in self.complaints:
                return self._wc_vote(data_id, NC_SHARE, vote)
            ok = len(nonce) == (16 if E == cm.ASCON else 12) and len(ct) >= 16 + 2 and not looks_plaintext(ct)
            res = None if ok else self._wc_vote(data_id, NC_FORMAT, vote)
            self.checked[data_id] = res
            return res
        if not isinstance(vc, str) or not isinstance(dh, str):
            return self._wc_vote(data_id, NC_SHARE, vote)          # encrypted record without escrow fields
        bundle = self.bundles.get(data_id)
        if bundle is None or sha256(bundle).hex() != dh:
            # Missing, late, or not the bundle the gateway anchored (e.g. relayed by a faulty peer):
            # discard it and wait. Non-delivery is attributed only when the delivery window closes.
            if bundle is not None:
                self._forget(data_id)
            return AWAIT
        if self.dealt[data_id][0].hex() != vc:                     # opened under other commitments:
            self._forget(data_id)                                  # reopen under the anchored ones
            self.receive(data_id, bytes.fromhex(vc), bundle)
        dealt = self.dealt[data_id]
        es = sd.entries(self.bundles[data_id])
        if es is None or any(sd.complaint_holds(nd.enc.P, es[k], None, data_id, dealt[0], k + 1)
                             for k, nd in enumerate(self.service.nodes)):
            return self._wc_vote(data_id, NC_SHARE, vote)          # malformed bundle or entry
        if data_id in self.complaints or self.peer_complaints.get(data_id):
            return self._wc_vote(data_id, NC_SHARE, vote)          # a node's entry is provably bad
        ok = True
        ok &= len(nonce) == (16 if E == cm.ASCON else 12) and len(ct) >= 16 + 2
        ok &= not looks_plaintext(ct)
        if E == cm.AES_PHE:
            ok &= bool(env.get("phe")) and all(0 < int(v, 16) < self.phe_n2 for v in env["phe"].values())
        res = None if ok else self._wc_vote(data_id, NC_FORMAT, vote)
        self.checked[data_id] = res
        return res

    def _forget(self, data_id):
        for m in (self.bundles, self.dealt, self.vault, self.complaints, self.peer_complaints):
            m.pop(data_id, None)

    def _wc_vote(self, data_id, reason, vote):
        if vote and not self.colluding:
            self.dep.c.tx(self.acct, "voteNonConformance", data_id, reason)
        return reason

    def verify_evidence(self, data_id, opening, reason):
        """Check a reader's non-conformance evidence: an opening (K, r0) of the commitment in the
        anchored envelope, under which the envelope does not open in the declared mode.
        Votes on-chain if the evidence holds."""
        k, r0 = opening
        dek = vss.key_bytes(k)
        rec = self.dep.record(data_id)
        ref, blob = self.storage(data_id)
        if sha256(ref.encode()) != rec["ref"] or sha256(blob, ref.encode()) != rec["H"]:
            return False                      # not the anchored object: not evidence
        env = json.loads(blob)
        h = env["h"]
        if not isinstance(h.get("vc"), str) or not vss.opens(bytes.fromhex(h["vc"]), k, r0):
            return False                      # presented key is not the gateway's committed key
        ok = h["mode"] == rec["E"] and h["cls"] == rec["C"]
        if ok and rec["E"] != cm.NONE:
            try:
                _open_body(env, rec["E"], dek)
            except Exception:
                ok = False
        if ok or self.colluding:
            return False                      # conformant: evidence rejected
        rc = self.dep.c.tx(self.acct, "voteNonConformance", data_id, reason)
        return int(rc["status"], 16) == 1


def looks_plaintext(ct: bytes, sample=256) -> bool:
    """AEAD ciphertext is indistinguishable from random bytes, of which about 37% are printable
    ASCII. Our plaintext bodies start with canonical JSON. Flag a body whose first `sample` bytes
    are at least 85% printable (8+ standard deviations above random for 64+ bytes)."""
    head = ct[:sample]
    if len(head) < 16:
        return False
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in head)
    return printable / len(head) >= 0.85


def _open_body(env, mode, dek):
    aad = sha256(canon(env["h"]))
    ct = base64.b64decode(env["ct"])
    nonce = bytes.fromhex(env["n"])
    if mode == cm.ASCON:
        return cm.ascon_decrypt(dek[:16], nonce, aad, ct)     # ASCON-AEAD128 uses the first 128 bits
    return cm.aes_decrypt(dek, nonce, aad, ct)


class KeyReleaseService:
    """t-of-n distributed KRS (n=1, t=1 gives the centralized baseline)."""

    def __init__(self, dep: Deployment, phe_pub, p, q, storage, n=None, t=None):
        self.dep = dep
        self.n = n or dep.n_krs
        self.t = t or dep.t_krs
        self.tp = th.ThresholdPaillier(phe_pub, p, q, self.n, self.t)
        self.nodes = [KRSNode(i + 1, dep.krs_accounts[i % len(dep.krs_accounts)], dep, self.tp.partial, storage)
                      for i in range(self.n)]
        for nd in self.nodes:
            nd.phe_n2 = phe_pub.n * phe_pub.n
            nd.service = self
        self.keyed_enabled = True      # Phase B: keyed write-time check by 3-party computation
        self.keyed = {}                # data_id -> 'pass' | 'fail' | 'abort'
        self.keyed_stats = []          # per batch: family, n, time_s, MB, rounds
        self.sampling = None           # None: check every record at write time; else {floor class: p}
        self._beacon = {}              # data_id -> hash of the block that anchored the record
        self._floor = {}               # device type -> on-chain floor class
        # Release policy and retries (journal revision). Times are in seconds of self.clock, which
        # simulations replace by a virtual clock.
        self.clock = time.monotonic
        self.mode = os.environ.get("KEYED_MODE", "full")   # 'full': tag inside the 3PC; 'opt': H, M revealed
        self.policy = {"backoff_s": 2.0, "max_attempts": 6, "deadline_s": 120.0}
        self.pending = {}              # data_id -> {attempts, first, next, timed_out}
        self.events = []               # (time, kind, data_id, detail) for experiments
        # Share delivery window: nodes wait up to grace_s for a bundle matching the anchored digest,
        # asking the gateway to resend every retry_s; only then is non-delivery attributed.
        self.delivery = {"grace_s": 30.0, "retry_s": 5.0}
        self.awaiting = {}             # data_id -> {first, next, requests}
        self.mailbox = []              # (due time, node, data_id, vc, bundle)
        self.net = None                # None: immediate delivery; else fn(node) -> delay s or None (lost)
        # Ablation switches: 'vss' (nodes check shares against commitments), 'delivery' (anchored
        # bundle digest, proof-carrying complaints, peer relay, delivery window). The keyed check is
        # switched by keyed_enabled.
        self.features = {"vss": True, "delivery": True}
        self.gateways = []             # gateways registered for resend requests
        self.redeliver = lambda d, idx: [g.resend(d, idx) for g in self.gateways]

    def keyed_check(self, data_ids, on_read=False):
        """Phase B: the nodes jointly check, without reconstructing any key, that each record's
        ciphertext is a valid encryption under the committed key in the declared cipher. Records
        that already failed the keyless check, plaintext records, and records whose bundle has not
        reached every node are skipped. Verdicts: 'pass' (key may be released), 'fail' (every honest
        node votes, the record is quarantined), 'abort' (some node deviated: the record stays
        pending, the abort is recorded on-chain and the check is retried with backoff). If a node
        is offline the check cannot run and the record stays pending."""
        import conformance_mpc as cmpc
        now = self.clock()
        gcm, asc = [], []
        for d in data_ids:
            if self.keyed.get(d) in ("pass", "fail"):
                continue
            if any(nd.checked.get(d, "unchecked") not in (None, "unchecked") for nd in self.nodes):
                continue
            rec = self.dep.record(d)
            if rec["E"] == cm.NONE:
                continue
            if not all(nd.online for nd in self.nodes) or any(d not in nd.vault for nd in self.nodes):
                self._pend(d, now, attempt=False)
                continue
            ref, blob = self.nodes[0].storage(d)
            env = json.loads(blob)
            item = {"id": d, "y": [nd._share(d)[1] for nd in self.nodes], "aad": sha256(canon(env["h"])),
                    "ct": base64.b64decode(env["ct"])}
            nonce = bytes.fromhex(env["n"])
            if rec["E"] == cm.ASCON:
                if len(nonce) != 16 or len(item["ct"]) < 16:
                    continue
                item["nonce"] = nonce
                asc.append(item)
            else:
                if len(nonce) != 12 or len(item["ct"]) < 16:
                    continue
                item["iv"] = nonce
                gcm.append(item)
        full = self.mode == "full"
        fns = (("gcm", gcm, cmpc.check_gcm_full if full else cmpc.check_gcm),
               ("ascon", asc, cmpc.check_ascon_loop if full else cmpc.check_ascon))
        out = {}

        def size_class(it):                  # blocks, rounded up to a power of two (at least 8)
            nb, c = -(-len(it["ct"]) // 16) + 3, 8
            while c < nb:
                c *= 2
            return c

        def chunks(items):
            """Batches of at most 256 records of one size class, so that a few large records
            (e.g. camera frames) do not make every record of the batch pay for their length."""
            items = sorted(items, key=lambda it: len(it["ct"]))
            cur = []
            for it in items:
                if cur and (len(cur) == 256 or size_class(it) != size_class(cur[0])):
                    yield cur
                    cur = []
                cur.append(it)
            if cur:
                yield cur
        for fam, items, fn in fns:
            for chunk in chunks(items):
                if getattr(self, "lie_hook", None):              # fault injection: a node lies in this run
                    chunk = self.lie_hook(chunk)
                verdicts, st = fn(chunk)
                self.keyed_stats.append(dict(family=fam, n=len(chunk), mode=self.mode, **st))
                for it, v in zip(chunk, verdicts):
                    out[it["id"]] = v
        for d, v in out.items():
            self.keyed[d] = v
            self.events.append((now, v, d, None))
            if v == "pass":
                self.pending.pop(d, None)
            elif v == "fail":
                self.pending.pop(d, None)
                for nd in self.nodes:
                    nd.checked[d] = NC_AEAD
                    nd._wc_vote(d, NC_AEAD, True)
            else:                                        # abort: keep pending, record, retry later
                p = self._pend(d, now, attempt=True)
                for nd in self.nodes:
                    if not nd.colluding:
                        nd.dep.c.tx(nd.acct, "reportCheckAbort", d, p["attempts"])
        return out

    def _pend(self, d, now, attempt):
        p = self.pending.setdefault(d, {"attempts": 0, "first": now, "next": now, "timed_out": False})
        if attempt:
            p["attempts"] += 1
        p["next"] = now + self.policy["backoff_s"] * 2 ** max(0, p["attempts"] - 1)
        return p

    def _pump(self):
        """Hand over the bundles whose network delay has elapsed."""
        if not self.mailbox:
            return
        now = self.clock()
        due = [m for m in self.mailbox if m[0] <= now]
        self.mailbox = [m for m in self.mailbox if m[0] > now]
        for _, nd, d, vc, bundle in due:
            if nd.online:
                nd.receive(d, vc, bundle)

    def status(self, d):
        """'pass' | 'fail' | 'pending' | 'awaiting_delivery' | 'unchecked' (keyed check)."""
        if d in self.awaiting:
            return "awaiting_delivery"
        v = self.keyed.get(d)
        if v in ("pass", "fail"):
            return v
        return "pending" if (v == "abort" or d in self.pending) else "unchecked"

    def tick(self):
        """Periodic work: deliver due bundles, re-check records waiting for their bundle, request
        resends, attribute non-delivery after the window, retry pending keyed checks and record
        timeouts. Returns the records whose keyed check was retried."""
        now = self.clock()
        self._pump()
        ready = []
        for d, st in list(self.awaiting.items()):
            self.sync(d)
            waiting = []
            for nd in self.nodes:
                if nd.online and not nd.colluding and nd.checked.get(d) == AWAIT:
                    if nd.write_check(d) == AWAIT:
                        waiting.append(nd)
            if not waiting:
                del self.awaiting[d]
                self.events.append((now, "delivered", d, st["requests"]))
                if self.selected(d) or st.get("read"):
                    ready.append(d)
            elif now >= st["first"] + self.delivery["grace_s"]:
                for nd in waiting:
                    nd.checked[d] = NC_UNDELIVERED
                    nd._wc_vote(d, NC_UNDELIVERED, True)
                del self.awaiting[d]
                self.events.append((now, "undelivered", d, st["requests"]))
            elif now >= st["next"]:
                if self.redeliver is not None:
                    self.redeliver(d, [nd.idx for nd in waiting])
                st["requests"] += 1
                st["next"] = now + self.delivery["retry_s"]
        retry = [d for d, p in self.pending.items()
                 if not p["timed_out"] and now >= p["next"] and p["attempts"] < self.policy["max_attempts"]]
        for d, p in self.pending.items():
            if not p["timed_out"] and now >= p["first"] + self.policy["deadline_s"]:
                p["timed_out"] = True                     # keep pending; record the event on-chain
                self.events.append((now, "timeout", d, p["attempts"]))
                for nd in self.nodes:
                    if not nd.colluding and nd.online:
                        nd.dep.c.tx(nd.acct, "reportCheckTimeout", d)
        todo = [d for d in ready + retry if d in self.pending or self.keyed.get(d) is None]
        if todo and self.keyed_enabled:
            self.keyed_check(todo)
        return todo

    # ---- risk-based audit sampling ------------------------------------------------------------
    def beacon(self, data_id):
        """Hash of the block that anchored the record. It is fixed only after the gateway has
        committed the record, so the gateway cannot know at write time whether it will be sampled
        (gateways are not block producers). Every node reads the same value from the chain."""
        if data_id not in self._beacon:
            logs = self.dep.chain.rpc("eth_getLogs", [{"address": self.dep.c.address, "fromBlock": "earliest",
                                                       "topics": [self.dep.topics["DecisionLogged"], "0x" + data_id.hex()]}])
            if not logs:
                return None
            self._beacon[data_id] = bytes.fromhex(logs[0]["blockHash"][2:])
        return self._beacon[data_id]

    def floor_class(self, data_id):
        """The on-chain floor class of the record's device type (not the class the gateway declared)."""
        dev = self.dep.record(data_id)["dev"]
        dtype = self.dep.c.view("devices", dev)[0]
        if dtype not in self._floor:
            self._floor[dtype] = int.from_bytes(self.dep.c.view("minClass", dtype)[0], "big")
        return self._floor[dtype]

    def selected(self, data_id):
        if self.sampling is None:
            return True
        b = self.beacon(data_id)
        if b is None:
            return False
        u = int.from_bytes(sha256(SAMPLE_TAG, b, data_id)[:8], "big") / 2 ** 64
        return u < self.sampling[self.floor_class(data_id)]

    def on_anchor(self, data_ids):
        """Write-time processing of newly anchored records: every node runs the keyless check on each
        record, and the keyed three-party check runs on the records selected for audit. Records not
        selected are checked by the release gate when first read."""
        for d in data_ids:
            self.write_check(d)
        sel = [d for d in data_ids if self.selected(d)]
        verdicts = self.keyed_check([d for d in sel if d not in self.awaiting]) \
            if (sel and self.keyed_enabled) else {}
        return sel, verdicts

    # ---- share delivery ----------------------------------------------------------------------
    def sync(self, data_id):
        """A node without the bundle gets it from a peer that has it (a colluding node refuses);
        complaints about bad entries are then verified by every other node."""
        if not self.features["delivery"]:
            return
        have = [nd for nd in self.nodes if data_id in nd.bundles and not nd.colluding and nd.online]
        for nd in self.nodes:
            if data_id not in nd.bundles and have and nd.online:
                src = have[0]
                nd.receive(data_id, src.dealt[data_id][0], src.bundles[data_id])
        for nd in self.nodes:
            if data_id in nd.complaints and not nd.colluding:
                for other in self.nodes:
                    if other is not nd:
                        other.verify_complaint(data_id, nd.idx, nd.complaints[data_id], nd.enc.P)

    def write_check(self, data_id, vote=True):
        """Every node checks the newly anchored record; returns the reasons found. A record whose
        bundle has not reached an honest node waits (AWAIT) for the delivery window."""
        self._pump()
        self.sync(data_id)
        res = [nd.write_check(data_id, vote) for nd in self.nodes if nd.online]
        if any(nd.online and not nd.colluding and nd.checked.get(data_id) == AWAIT for nd in self.nodes):
            now = self.clock()
            self.awaiting.setdefault(data_id, {"first": now, "next": now + self.delivery["retry_s"], "requests": 0})
        return res

    def deposit(self, data_id, vc, bundle, recipients=None):
        """The gateway hands the delivery bundle to the nodes (all of them unless `recipients`
        says otherwise); each node takes and checks its own entry. With a network model
        (self.net) a bundle can arrive late or be lost."""
        rec = self.nodes if recipients is None else recipients
        oks = []
        for nd in rec:
            delay = self.net(nd) if self.net else 0.0
            if delay is None:
                oks.append(None)                              # lost in transit
            elif delay <= 0:
                oks.append(nd.receive(data_id, vc, bundle))
            else:
                self.mailbox.append((self.clock() + delay, nd, data_id, vc, bundle))
                oks.append(None)
        self.sync(data_id)
        return oks

    def release(self, data_id, user, user_pub, tx_hash, phe_values=None):
        """Contacts nodes until t have answered (each verifies the grant itself). A read of a record
        whose keyed check is pending (aborted earlier) triggers one more attempt first."""
        if self.keyed_enabled and self.keyed.get(data_id) == "abort" and \
                not self.pending.get(data_id, {}).get("timed_out", False):
            self.keyed_check([data_id], on_read=True)
        got = []
        for node in self.nodes:
            r = node.release(data_id, user, user_pub, tx_hash, phe_values)
            if r is not None:
                got.append(r)
            if len(got) == self.t:
                break
        return got if len(got) == self.t else None


# --------------------------------------------------------------------------
class UtilizationMonitor:
    """Gateway CPU headroom c = 1 - busy fraction over a sliding window."""

    def __init__(self, window=1.0):
        self.window, self.busy, self.lock = window, [], threading.Lock()

    def add(self, t0, t1):
        with self.lock:
            self.busy.append((t0, t1))

    def headroom(self):
        now = time.perf_counter()
        lo = now - self.window
        with self.lock:
            self.busy = [(a, b) for a, b in self.busy if b > lo]
            used = sum(min(b, now) - max(a, lo) for a, b in self.busy)
        return max(0.0, 1.0 - used / self.window)


class Gateway:
    def __init__(self, dep: Deployment, account, krs: KeyReleaseService, phe_pub, sql, ipfs,
                 ipfs_threshold=4096, all_ipfs=False, load_fn=None, power=1.0):
        self.dep, self.acct, self.krs = dep, account, krs
        self.phe_pub = phe_pub
        self.mask_master = os.urandom(32)
        self.dealings = {}                                 # data_id -> (vc, delivery bundle), until deposited
        self.sent = {}                                     # data_id -> (vc, bundle, withheld nodes), for resends
        self.alt_bundles = {}                              # test hook: data_id -> (other bundle, its recipients)
        if hasattr(krs, "gateways"):
            krs.gateways.append(self)
        self.mask_epoch_s = 86400          # masking key rotates daily: tokens link only within one epoch
        self.sql, self.ipfs = sql, ipfs
        self.ipfs_threshold = ipfs_threshold
        self.all_ipfs = all_ipfs
        self.index = {}   # off-chain index dataId -> storage reference
        self.util = UtilizationMonitor()
        self.power = power
        self.load_fn = load_fn or self._default_load

    def _default_load(self):
        c = self.util.headroom()
        m = edge.gateway_load()[1]
        return c, m, self.power

    # ---- Edge analysis + decision (Algorithm 1)
    def analyse(self, r: edge.Record):
        S = edge.sensitivity(r.dtype, r.payload)
        c, m, b = self.load_fn()
        R = edge.resource_score(c, m, b, r.net)
        C, E = edge.decide(r.dtype, S, R, r.budget_ms, r.rt)
        return S, R, C, E

    # ---- Protection
    def protect(self, r: edge.Record, C: int, E: int, header_override=None, encrypt_as=None,
                store_plaintext=False, disguise=False, commit_other_key=False, inconsistent=False,
                garble_share=(), binary_plaintext=False, substitute=False, bundle_to=None, bad_share=()):
        """header_override / encrypt_as / store_plaintext are used only by the
        non-conformance experiments to emulate a misbehaving gateway."""
        prof = edge.PROFILES[r.dtype]
        header = {"v": 2, "id": r.data_id.hex(), "dtype": r.dtype, "cls": C, "mode": E, "ts": r.ts}
        payload = dict(r.payload)
        masked, phe = {}, {}
        if E == cm.AES_MASK:
            epoch = int(r.ts // self.mask_epoch_s)
            mask_key = hmac.new(self.mask_master, b"mask-epoch|%d" % epoch, hashlib.sha256).digest()
            header["ep"] = epoch
            for f in prof["ids"]:
                if f in payload:
                    masked[f] = cm.mask_token(mask_key, str(payload.pop(f)))
            header["dev"] = cm.mask_token(mask_key, r.dev_id)
        elif E == cm.NONE:
            header["dev"] = r.dev_id
        if E == cm.AES_PHE:
            for f in prof["phe"]:
                phe[f] = format(self.phe_pub.encrypt(cm.fp_encode(payload.pop(f))), "x")
        header["masked"] = masked
        if substitute:                       # fabricated readings, honestly encrypted (out of scope)
            payload = {k: (0 if isinstance(v, bool) else 0.0) if isinstance(v, (int, float)) else v
                       for k, v in payload.items()}
        body = canon(payload) + (b"\x00" + r.blob if r.blob else b"")
        if binary_plaintext:
            # The device's raw binary frames (sync word, sequence, timestamp, float32 readings,
            # CRC-32), eight samples per record, stored as the "ciphertext" with a correct nonce
            # length: mostly non-printable bytes, so the keyless plaintext test does not see it.
            import struct
            import zlib
            nums = [float(v) for v in r.payload.values() if isinstance(v, (int, float))]
            frames = b""
            for k in range(8):
                f = b"\xa5\x5a" + struct.pack("<HQ", k, int(r.ts * 1000) + 1000 * k) + \
                    b"".join(struct.pack("<f", v * (1 + 0.01 * k)) for v in nums)
                frames += f + struct.pack("<I", zlib.crc32(f))
            body = frames + (r.blob or b"")
            store_plaintext = True
            disguise = True
        mode = E if encrypt_as is None else encrypt_as
        dek, nonce = None, b""
        if E != cm.NONE:
            k = vss.new_key()
            dek = vss.key_bytes(k)
            # commit_other_key: the header commits to (and the nodes receive) a key other than the
            # one used to encrypt; Phase A cannot see this, the tag check or the first read does.
            vc, shares = vss.deal(vss.new_key() if commit_other_key else k)
            if inconsistent:                 # shares of a key other than the committed one
                shares = vss.deal(vss.new_key())[1]
            if bad_share:                    # well-formed entry, but the share is off the committed line
                shares = [(i, (y + 1) % vss.N, z) if i in bad_share else (i, y, z) for i, y, z in shares]
            bundle = sd.make_bundle([nd.enc.P for nd in self.krs.nodes], r.data_id, vc, shares, garble_share)
            self.dealings[r.data_id] = (vc, bundle)
            if bundle_to is not None:        # a second, different bundle for some nodes (test hook)
                other = sd.make_bundle([nd.enc.P for nd in self.krs.nodes], r.data_id, vc, shares, (1, 2, 3))
                self.alt_bundles[r.data_id] = (other, set(bundle_to))
            header["vc"] = vc.hex()
            header["dh"] = sha256(bundle).hex()     # binds the delivery bundle to the anchored record
        if header_override:
            header.update(header_override)
        aad = sha256(canon(header))          # the header is bound as associated data through its hash
        if E == cm.NONE or store_plaintext:
            ct = body
            if disguise and E != cm.NONE:    # correct nonce length for the declared cipher
                nonce = os.urandom(16 if E == cm.ASCON else 12)
        elif mode == cm.ASCON:
            nonce = os.urandom(16)
            ct = cm.ascon_encrypt(dek[:16], nonce, aad, body)
        else:
            nonce = os.urandom(12)
            ct = cm.aes_encrypt(dek, nonce, aad, body)
        if disguise:
            nonce = nonce[:12]     # mimic the AES-GCM framing so keyless checks cannot tell
        env = {"h": header, "n": nonce.hex(), "phe": phe, "ct": base64.b64encode(ct).decode()}
        return canon(env), dek

    def store(self, blob: bytes) -> str:
        if self.all_ipfs or len(blob) > self.ipfs_threshold:
            return "ipfs:" + self.ipfs.add(blob)
        return self.sql.put(blob)

    def fetch(self, ref):
        if ref.startswith("ipfs:"):
            return self.ipfs.cat(ref[5:])
        return self.sql.get(ref)

    def storage_view(self, data_id):
        ref = self.index[data_id]
        return ref, self.fetch(ref)

    def anchor(self, r, C, E, h, ref):
        rc = self.dep.c.tx(self.acct, "logDecision", r.data_id, b32(r.dev_id), C, E, h, sha256(ref.encode()))
        accepted = any(lg["topics"][0] == self.dep.topics["DecisionLogged"] for lg in rc["logs"])
        return accepted, int(rc["gasUsed"], 16)

    def deposit(self, data_id, withhold=()):
        """Hand the delivery bundle to the KRS nodes. `withhold` lists node indices the gateway
        does not deliver to, now or on request (test hook). The bundle is kept for resends."""
        vc, bundle = self.dealings.pop(data_id)
        self.sent[data_id] = (vc, bundle, set(withhold))
        if data_id in self.alt_bundles:          # misbehaving gateway: some nodes get another bundle
            other, to = self.alt_bundles[data_id]
            self.krs.deposit(data_id, vc, other, [nd for nd in self.krs.nodes if nd.idx in to])
            withhold = set(withhold) | to
            self.sent[data_id] = (vc, bundle, withhold)
        rec = [nd for nd in self.krs.nodes if nd.idx not in withhold]
        return self.krs.deposit(data_id, vc, bundle, rec)

    def resend(self, data_id, node_idx):
        """A node asks for its bundle again (delivery window); an honest gateway resends it."""
        if data_id not in self.sent:
            return
        vc, bundle, withhold = self.sent[data_id]
        if data_id in self.alt_bundles:          # the misbehaving gateway resends the other bundle
            other, to = self.alt_bundles[data_id]
            rec = [nd for nd in self.krs.nodes if nd.idx in node_idx and nd.idx in to]
            if rec:
                self.krs.deposit(data_id, vc, other, rec)
        rec = [nd for nd in self.krs.nodes if nd.idx in node_idx and nd.idx not in withhold]
        if rec:
            self.krs.deposit(data_id, vc, bundle, rec)

    def ingest(self, r: edge.Record, override=None, deposit_key=None, withhold=(), **misbehave):
        """Full write path. `override=(C, E)` and `misbehave` emulate a malicious gateway."""
        tm = Timer()
        t_start = time.perf_counter()
        S, R, C, E = tm.run("edge_analysis", self.analyse, r)
        if override:
            C, E = override
        if deposit_key is not None:
            misbehave["inconsistent"] = True
        env, dek = tm.run("encrypt", self.protect, r, C, E, **misbehave)
        ref = tm.run("store", self.store, env)
        h = tm.run("hash", sha256, env, ref.encode())
        if dek is not None:
            tm.run("key_deposit", self.deposit, r.data_id, withhold)
        self.util.add(t_start, time.perf_counter())
        accepted, gas = tm.run("chain_anchor", self.anchor, r, C, E, h, ref)
        if accepted:
            self.index[r.data_id] = ref
        return dict(S=S, R=R, C=C, E=E, accepted=accepted, gas=gas, size=len(env), ref=ref, t=tm.t)


# --------------------------------------------------------------------------
class Client:
    def __init__(self, dep: Deployment, account, gw: Gateway, krs: KeyReleaseService, hybrid=True):
        self.dep, self.acct, self.gw, self.krs = dep, account, gw, krs
        self.keys = cm.UserKeys() if hybrid else None
        if not hybrid:
            self.sk, pk = cm.x25519_keypair()
            self.pub = pk
        else:
            self.pub = self.keys.pub

    def _unwrap(self, blob, ctx):
        return cm.unwrap_key(self.keys if self.keys else self.sk, blob, ctx)

    def fetch(self, ref):
        return self.gw.fetch(ref)

    def _share_of(self, p, data_id):
        x, blob = p["share"]
        raw = self._unwrap(blob, data_id + bytes([x]))
        return x, int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")

    def _key_from_shares(self, data_id, parts, tx_hash, vc):
        """Reconstruct (K, r0) from verified shares. A share that fails its check against the
        commitments identifies a faulty node; the reader then asks the remaining node."""
        good, faulty = [], []

        def take(p):
            if "share" not in p:                 # the node holds no share for this record
                return
            sh = self._share_of(p, data_id)
            if vss.verify_share(vc, *sh):
                good.append(sh)
            else:
                faulty.append(p["idx"])
        for p in parts:
            take(p)
        if len(good) < 2:
            asked = {p["idx"] for p in parts}
            for nd in self.krs.nodes:
                if nd.idx not in asked and len(good) < 2:
                    e = nd.release(data_id, self.acct, self.pub, tx_hash)
                    if e is not None and "share" in e:
                        take(e)
        self.last_faulty = faulty
        return vss.reconstruct(good[:2]) if len(good) >= 2 else None

    def retrieve(self, data_id: bytes, report=True):
        """Authorized retrieval. Returns (status, plaintext_or_None, timings, gas)."""
        tm = Timer()
        self.last_faulty = []
        rc = tm.run("access_request", self.dep.c.tx, self.acct, "requestAccess", data_id)
        gas = int(rc["gasUsed"], 16)
        if not any(lg["topics"][0] == self.dep.topics["AccessGranted"] for lg in rc["logs"]):
            return "DENIED", None, tm.t, gas
        ref = self.gw.index[data_id]
        blob = tm.run("fetch", self.fetch, ref)
        rec = tm.run("chain_read", self.dep.record, data_id)

        def verify():
            return sha256(ref.encode()) == rec["ref"] and sha256(blob, ref.encode()) == rec["H"]
        if not tm.run("verify", verify):
            if report:
                rc2 = self.dep.c.tx(self.acct, "reportTamper", data_id, sha256(blob, ref.encode()))
                gas += int(rc2["gasUsed"], 16)
            return "TAMPER", None, tm.t, gas
        env = json.loads(blob)
        h = env["h"]

        def nonconformant(reason, opening=None):
            if report:
                self.dep.c.tx(self.acct, "reportNonConformance", data_id, reason)
                if opening is not None:
                    for node in self.krs.nodes:
                        node.verify_evidence(data_id, opening, reason)
            return "NONCONFORMANT", None, tm.t, gas

        mode = rec["E"]
        dek = opening = None
        if mode != cm.NONE:
            parts = tm.run("key_release", self.krs.release, data_id, self.acct, self.pub, rc["transactionHash"],
                           env["phe"] or None)
            if parts is None:
                st = self.krs.status(data_id) if hasattr(self.krs, "status") else "unchecked"
                return ("KEY_PENDING" if st in ("pending", "awaiting_delivery") else "KEY_REFUSED"), None, tm.t, gas

            try:
                vc = bytes.fromhex(h["vc"])
            except Exception:
                return nonconformant(NC_SHARE)
            opening = tm.run("key_combine", self._key_from_shares, data_id, parts, rc["transactionHash"], vc)
            if opening is None:
                return "KEY_REFUSED", None, tm.t, gas
            dek = vss.key_bytes(opening[0])
        if h.get("mode") != mode or h.get("cls") != rec["C"] or h.get("id") != data_id.hex():
            return nonconformant(NC_HEADER, opening)

        def open_env():
            body = base64.b64decode(env["ct"]) if mode == cm.NONE else _open_body(env, mode, dek)
            js, _, raw = body.partition(b"\x00")
            out = json.loads(js)
            out.update(h["masked"])
            if env["phe"]:
                for k in env["phe"]:
                    out[k] = cm.fp_decode(self.krs.tp.combine({p["idx"]: p["phe"][k] for p in parts}))
            return out, raw
        try:
            pt = tm.run("decrypt", open_env)
        except Exception:
            return nonconformant(NC_AEAD, opening)
        return "OK", pt, tm.t, gas

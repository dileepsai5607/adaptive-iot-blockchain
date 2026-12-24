"""Each KRS node in its own operating-system process.

A node process owns its vault (its sealed key shares), its delivery key and its MP-SPDZ party. The
coordinator that schedules work sends only public data: delivery bundles (encrypted to the nodes),
record identifiers with storage references, public batch plans and access-grant transactions. For
the keyed check each node adds its own shares to the batch, writes its own input file and runs its
own party; no process other than node p ever holds node p's shares.

    RemoteKRS(chain_url, address, sqlite_path)   starts three node processes
    .deposit(data_id, vc, bundle)                 gives the bundle to the nodes
    .on_anchor([(data_id, ref)])                  keyless check at every node, then the keyed check
    .release(data_id, user, user_pub, tx, ref)    wrapped shares from two nodes (gate as in-process)
"""
import multiprocessing as mp
import os
import secrets
import sys
import threading
from multiprocessing.connection import Client as Conn, Listener

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class _PubNode:
    def __init__(self, P):
        from coincurve import PublicKey
        self.enc = type("K", (), {"P": PublicKey(P)})()


def _serve(idx, chain_url, address, db_path, port, authkey, ready):
    import framework as fw
    import conformance_mpc as cmpc
    from storage import SQLStore
    dep = fw.Deployment.attach(chain_url, address)
    store = SQLStore(db_path)
    refs = {}

    def storage(d):
        return refs[d], store.get(refs[d])
    node = fw.KRSNode(idx, dep.krs_accounts[idx - 1], dep, lambda *a: None, storage)
    node.phe_n2 = 1 << 4096
    keyed = {}
    attempts = {}
    lst = Listener(("127.0.0.1", port), authkey=authkey)
    ready.set()
    while True:
        conn = lst.accept()
        try:
            while True:
                try:
                    op, a = conn.recv()
                except EOFError:
                    break
                if op == "pub":
                    conn.send(node.enc.P.format(compressed=True))
                elif op == "peers":
                    node.service = type("S", (), {"nodes": [_PubNode(P) for P in a], "keyed_enabled": False,
                                                  "keyed": {}, "sync": lambda self, d: None})()
                    conn.send(True)
                elif op == "receive":
                    d, vc, bundle = a
                    conn.send(node.receive(d, vc, bundle))
                elif op == "bundle":
                    d = a
                    conn.send((node.dealt[d][0], node.bundles[d]) if d in node.bundles and not node.colluding else None)
                elif op == "complaint":
                    conn.send(node.complaints.get(a))
                elif op == "verify_complaint":
                    d, from_idx, ev, from_P = a
                    from coincurve import PublicKey
                    conn.send(node.verify_complaint(d, from_idx, ev, PublicKey(from_P)))
                elif op == "write_check":
                    d, ref = a
                    refs[d] = ref
                    conn.send(node.write_check(d))
                elif op == "has_share":
                    conn.send(a in node.vault)
                elif op == "mpc":
                    pl, ids, p, mpc_port = a
                    ys = [node._share(d)[1] for d in ids]        # this node's own shares only
                    out = cmpc.run_party(pl["prog"], p, cmpc.party_words(pl, p, ys), port=mpc_port)
                    v = cmpc.verdicts_from(pl, out)
                    for d, x in zip(ids, v):
                        keyed[d] = x
                        if x == "fail":
                            node.checked[d] = fw.NC_AEAD
                            node._wc_vote(d, fw.NC_AEAD, True)
                        elif x == "abort":              # stays pending; retried by the coordinator
                            attempts[d] = attempts.get(d, 0) + 1
                            dep.c.tx(node.acct, "reportCheckAbort", d, attempts[d])
                    conn.send((v, cmpc.stats_from(out)))
                elif op == "release":
                    d, user, user_pub, tx = a
                    if node.checked.get(d, "unchecked") == "unchecked":
                        conn.send({"need": "write_check"})
                    elif node.checked[d] is None and keyed.get(d) != "pass":
                        conn.send({"need": "keyed"})          # not checked, or aborted: pending
                    else:
                        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
                        import crypto_modes as cm
                        pub = (X25519PublicKey.from_public_bytes(user_pub[0]),
                               cm.mlkem.MLKEM768PublicKey.from_public_bytes(user_pub[1]))
                        conn.send(node.release(d, user, pub, tx))
                elif op == "stop":
                    conn.send(True)
                    return
        finally:
            conn.close()


class RemoteNode:
    def __init__(self, idx, port, authkey):
        self.idx, self.port, self.authkey = idx, port, authkey
        self._c = None
        self._lock = threading.Lock()

    def call(self, op, a=None):
        with self._lock:
            if self._c is None:
                self._c = Conn(("127.0.0.1", self.port), authkey=self.authkey)
            self._c.send((op, a))
            return self._c.recv()


class RemoteKRS:
    def __init__(self, chain_url, address, db_path, base_port=17100, n=3, t=2):
        self.authkey = secrets.token_bytes(16)
        ctx = mp.get_context("spawn")
        self.procs, self.nodes = [], []
        for i in range(1, n + 1):
            ev = ctx.Event()
            pr = ctx.Process(target=_serve, args=(i, chain_url, address, db_path, base_port + i, self.authkey, ev),
                             daemon=True)
            pr.start()
            ev.wait(60)
            self.procs.append(pr)
            self.nodes.append(RemoteNode(i, base_port + i, self.authkey))
        pubs = [nd.call("pub") for nd in self.nodes]
        from coincurve import PublicKey
        for nd, P in zip(self.nodes, pubs):
            nd.call("peers", pubs)
            nd.enc = type("K", (), {"P": PublicKey(P)})()
        self.pubs = pubs
        self.t = t
        self.mpc_port = 14500

    # -- share delivery
    def deposit(self, data_id, vc, bundle, recipients=None):
        rec = self.nodes if recipients is None else recipients
        return [nd.call("receive", (data_id, vc, bundle)) for nd in rec]

    def _sync(self, data_id):
        have = None
        for nd in self.nodes:
            have = have or nd.call("bundle", data_id)
        if have:
            for nd in self.nodes:
                if nd.call("bundle", data_id) is None:
                    nd.call("receive", (data_id, have[0], have[1]))
        for nd in self.nodes:
            ev = nd.call("complaint", data_id)
            if ev is not None:
                for other in self.nodes:
                    if other is not nd:
                        other.call("verify_complaint", (data_id, nd.idx, ev, self.pubs[nd.idx - 1]))

    # -- write time
    def write_check(self, data_id, ref):
        self._sync(data_id)
        return [nd.call("write_check", (data_id, ref)) for nd in self.nodes]

    def keyed_check(self, items_by_family):
        """items_by_family: {'gcm'|'ascon': [(data_id, public item)]}. Every node runs its own party."""
        import conformance_mpc as cmpc
        out, stats = {}, []
        def size_class(it):
            nb, c = -(-len(it[1]["ct"]) // 16) + 3, 8
            while c < nb:
                c *= 2
            return c

        def chunks(items):                       # one size class per batch, at most 256 records
            items = sorted(items, key=lambda x: len(x[1]["ct"]))
            cur = []
            for it in items:
                if cur and (len(cur) == 256 or size_class(it) != size_class(cur[0])):
                    yield cur
                    cur = []
                cur.append(it)
            if cur:
                yield cur
        for fam, items in items_by_family.items():
            for chunk in chunks(items):
                pl = cmpc.plan(fam, [it for _, it in chunk])
                ids = [d for d, _ in chunk]
                self.mpc_port += 10
                res = [None] * len(self.nodes)

                def run(j, nd):
                    res[j] = nd.call("mpc", (pl, ids, j, self.mpc_port))
                th = [threading.Thread(target=run, args=(j, nd)) for j, nd in enumerate(self.nodes)]
                [x.start() for x in th]
                [x.join() for x in th]
                v0, st = res[0]
                stats.append(dict(family=fam, n=len(chunk), **st))
                for d, v in zip(ids, v0):
                    out[d] = [r[0][ids.index(d)] for r in res]          # every node's own verdict
        return out, stats

    def release(self, data_id, user, user_pub, tx_hash):
        got = []
        for nd in self.nodes:
            r = nd.call("release", (data_id, user, user_pub, tx_hash))
            if isinstance(r, dict) and "need" in r:
                return r
            if r is not None:
                got.append(r)
            if len(got) == self.t:
                break
        return got if len(got) == self.t else None

    def stop(self):
        for nd in self.nodes:
            try:
                nd.call("stop")
            except Exception:
                pass

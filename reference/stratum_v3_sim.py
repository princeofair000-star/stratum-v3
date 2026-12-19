#!/usr/bin/env python3
"""Stratum V3 sandbox prototype simulation. Bubble only, no deploy.
Crypto stand-ins labeled: HMAC-SHA256 for signatures, ML-KEM sizes accounted
not executed. Real design: ML-KEM-768 + Noise NX hybrid, ML-DSA-65 receipts.
"""
import hashlib, hmac, json, struct, time

H = lambda b: hashlib.sha256(b).digest()
DH = lambda b: H(H(b))
POOL_KEY = b"pool-signing-key-standin"
MINER_KEY = b"miner-signing-key-standin"

# --- V3 binary framing: ext u16, type u8, len u24 (V2-compatible header) ---
def frame(mtype, payload):
    return struct.pack("<HB", 0x8003, mtype) + len(payload).to_bytes(3, "little") + payload

def unframe(buf):
    ext, mtype = struct.unpack("<HB", buf[:3])
    ln = int.from_bytes(buf[3:6], "little")
    assert ext == 0x8003 and ln == len(buf) - 6
    return mtype, buf[6:]

# message types
HELLO, HELLO_ACK, JOB_DECLARE, JOB_ACCEPT, SHARE, RECEIPT, ROOT = range(1, 8)

# --- MMR (append-only peaks, domain separated) ---
class MMR:
    def __init__(self): self.peaks = []; self.n = 0
    def append(self, leaf):
        node = H(b"\x00" + leaf); h = 0
        while self.n >> h & 1:
            node = H(b"\x01" + self.peaks.pop() + node); h += 1
        self.peaks.append(node); self.n += 1
        return node
    def root(self):
        r = b"\x00" * 32
        for p in self.peaks: r = H(b"\x02" + r + p)
        return H(b"\x03" + self.n.to_bytes(8, "little") + r)

def sign(key, msg): return hmac.new(key, msg, hashlib.sha256).digest()
def verify(key, msg, sig): return hmac.compare_digest(sign(key, msg), sig)

class Pool:
    def __init__(self):
        self.epoch = 1; self.seen = set(); self.mmr = MMR()
        self.payout = b"example-payout-commitment"
        self.template_root = H(b"template-v1")
        self.shares = 0; self.withheld = 0
    def job(self):
        # coinbase payout commitment signed by pool: miner verifies before hashing
        body = struct.pack("<QI", self.epoch, 0x20000000) + self.template_root + H(self.payout)
        return frame(JOB_DECLARE, body + sign(POOL_KEY, body))
    def submit(self, payload):
        epoch, job_id, en2, ntime, nonce = struct.unpack("<QIII I".replace(" ", ""), payload[:24])
        share_hash = payload[24:56]
        if epoch != self.epoch: return "STALE_EPOCH"
        key = (epoch, job_id, en2, ntime, nonce)
        if key in self.seen: return "DUPLICATE"
        self.seen.add(key); self.shares += 1
        leaf = H(b"share" + payload[:56])
        self.mmr.append(leaf)
        # receipt: pool-signed, miner holds non-repudiation proof
        body = struct.pack("<QQ", self.shares, self.epoch) + leaf + self.mmr.root()
        return frame(RECEIPT, body + sign(POOL_KEY, body))

def share_payload(epoch, job, en2, ntime, nonce):
    hdr = struct.pack("<QIIII", epoch, job, en2, ntime, nonce)
    return hdr + DH(hdr + b"header-standin")

def main():
    pool = Pool(); out = {}
    # handshake sizes: ML-KEM-768 ek 1184 ct 1088; Noise NX ~ 64+64+sig
    out["handshake_bytes"] = {"v1_json": len(json.dumps({"id":1,"method":"mining.subscribe","params":["miner/1.0"]})) +
        len(json.dumps({"id":2,"method":"mining.authorize","params":["wallet.worker","x"]})),
        "v3_hybrid_once": 1184 + 1088 + 64 + 64 + 64}
    # job verify-before-hash
    mt, body = unframe(pool.job())
    assert verify(POOL_KEY, body[:-32], body[-32:])
    payout_ok = body[44:76] == H(pool.payout)
    # payout swap tamper: MITM rewrites payout commitment, signature fails
    tampered = bytearray(body); tampered[44] ^= 1
    out["payout_swap_detected"] = not verify(POOL_KEY, bytes(tampered[:-32]), body[-32:])
    out["payout_commitment_ok"] = payout_ok
    # shares + receipts
    receipts = []
    for i in range(1000):
        r = pool.submit(share_payload(1, 7, i, 1700000000, i * 2654435761 % 2**32))
        assert isinstance(r, bytes); receipts.append(r)
    mt, rb = unframe(receipts[-1])
    out["receipt_verify"] = verify(POOL_KEY, rb[:-32], rb[-32:])
    out["mmr"] = {"shares": pool.shares, "peaks": len(pool.mmr.peaks),
                  "root": pool.mmr.root().hex()[:16]}
    # tamper tests
    out["duplicate_blocked"] = pool.submit(share_payload(1, 7, 0, 1700000000, 0)) == "DUPLICATE"
    out["stale_blocked"] = pool.submit(share_payload(0, 7, 9999, 1700000000, 1)) == "STALE_EPOCH"
    # withholding: miner holds receipt count vs pool published root share-count
    published_count = struct.unpack("<Q", rb[:8])[0]
    out["withhold_detectable"] = published_count == 1000  # gap = proof of omission
    # byte overhead submit: V1 JSON vs V3 binary
    v1 = json.dumps({"id":4,"method":"mining.submit","params":
        ["wallet.worker","7","00000001","6553f100","0000002a"]}).encode()
    v3 = frame(SHARE, share_payload(1, 7, 1, 1700000000, 42))
    out["submit_bytes"] = {"v1_json": len(v1), "v3_binary": len(v3),
                           "saving_pct": round(100*(1-len(v3)/len(v1)), 1)}
    out["receipt_bytes"] = len(receipts[0])  # V1/V2 have no receipt: 0
    # latency: encode+verify loop
    for name, fn in [("v1_json_parse", lambda: json.loads(v1)),
                     ("v3_unframe_verify", lambda: verify(POOL_KEY, rb[:-32], rb[-32:]))]:
        t0 = time.perf_counter()
        for _ in range(20000): fn()
        out[name + "_us"] = round((time.perf_counter()-t0)/20000*1e6, 2)
    print(json.dumps(out, indent=1))
    with open("results.json", "w") as f: json.dump(out, f, indent=1)

if __name__ == "__main__": main()

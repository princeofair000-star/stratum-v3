# Stratum V3 Specification — Draft 0.1

Originated by Aaron Harrison, developed with Demi. Apache License 2.0.
Status: draft for public review. Not deployed; no pool speaks V3 yet.

## 1. Design principle

V1 trusted the wire. V2 encrypted the wire and declared the job.
V3: every claim carries a proof the other side can check later.

## 2. Framing

V2-compatible binary header, 6 bytes: extension u16 LE = 0x8003,
message type u8, payload length u24 LE.

Message types: 1 HELLO, 2 HELLO_ACK, 3 JOB_DECLARE, 4 JOB_ACCEPT,
5 SHARE, 6 RECEIPT, 7 ROOT.

## 3. Handshake

ML-KEM-768 (encapsulation key 1,184 B, ciphertext 1,088 B) hybrid with
Noise NX secp256k1 EllSwift + ChaChaPoly, secrets combined via HKDF.
Pool authority certificate ML-DSA-65 signed. Session cost 2,464 B once.
Downgrade to V2, then V1, only with signed/logged downgrade notice and
explicit insecure warning; silent downgrade is a protocol violation.

## 4. Jobs and payout commitment

JOB_DECLARE carries epoch u64, version u32, template root 32 B,
payout commitment = SHA-256 of canonical payout outputs 32 B, and pool
ML-DSA-65 signature over the body. Miner MUST verify signature and
commitment against its configured payout before hashing; mismatch MUST
refuse work. Miner-declared templates (V2 JDP) retained; pool appends
hash of every accepted/rejected template to signed MMR transparency log.

## 5. Shares, receipts, roots

SHARE payload: epoch u64, job u32, extranonce2 u32, ntime u32,
nonce u32, share hash 32 B (62 B framed vs 106 B V1 JSON in prototype).
Pool MUST reject duplicate (epoch, job, extranonce2, ntime, nonce) and
stale-epoch shares. For each accepted share pool returns RECEIPT:
share count u64, epoch u64, leaf hash 32 B, current MMR root 32 B,
pool signature. Per epoch pool publishes signed ROOT (count, epoch,
root). Miner-held receipts vs published root: count gap is omission
evidence. Inclusion proofs are O(log n) hashes (bound 128; ~17 at 100k).
Batch-root signing per epoch MAY replace per-share signatures at scale,
receipts then being inclusion proofs against the signed root.

MMR: domain-separated SHA-256, leaf prefix 0x00, node 0x01, peak fold
0x02, root 0x03 with leaf count u64 LE. Promote-odd; never duplicate.

## 6. Vardiff and timeliness

Difficulty changes are signed and bounded to 1/4x–4x per step.
Receipt deadline is negotiated at handshake; late/missing receipt is
classified omission evidence, never proof of malice. Found-block delay
is visible against epoch root timing: detection, not prevention.

## 7. State machine

Init → Handshake → Authorized → Mining; Closed absorbing.
Ada SPARK model in `ada/`: GNATprove level 2, 22/22 checks proved
(state transitions, share admission, proof bound, verify-before-release,
vardiff bound, timeliness classes).

## 8. Security notes and limits

Prototype uses HMAC stand-in signatures; ML-KEM/ML-DSA sizes are real,
execution is not yet in the reference sim. V3 does not change hash
probability or hashrate. Adoption requires pool and firmware support;
until then miners continue on V1/V2.

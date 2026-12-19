# Stratum V3 — Proof-Carrying Mining Protocol (Draft)

**Status: public draft for review. Not deployed. No pool speaks V3 yet.**
Originated by Aaron Harrison, developed with Demi. Apache License 2.0.

Stratum V1 trusted the wire. Stratum V2 encrypted the wire and let miners
declare jobs. **Stratum V3 makes every claim carry a proof the other side
can check later.**

## What V3 adds

1. **Post-quantum hybrid handshake** — ML-KEM-768 + Noise NX (secp256k1),
   HKDF-combined. Harvest-now-decrypt-later closed; classical security
   intact if either component holds. 2,464 bytes once per connection.
2. **Coinbase payout commitment** — every job carries a pool-signed
   (ML-DSA-65) hash of payout outputs. Miner verifies before hashing;
   mismatch means refuse work. MITM payout swap becomes signature failure.
3. **Miner template negotiation + transparency log** — V2 job declaration
   kept; accepted/rejected template hashes appended to a pool-signed MMR,
   making censorship/rejection patterns auditable.
4. **Share receipt non-repudiation** — every accepted share returns a
   pool-signed receipt (count, epoch, leaf, MMR root). Withholding becomes
   a count gap between receipts held and root published: omission is
   evidence, not accusation.
5. **Share watchdog dedup** — exact epoch-scoped duplicate/stale blocking.
6. **Transparent vardiff** — signed difficulty changes, bounded 1/4x–4x
   per step, auditable share-rate math.
7. **Anti-withholding timeliness** — receipt deadline; late/missing is
   omission evidence, never claimed as proof of malice.
8. **Binary framing** (V2-compatible header, extension 0x8003) and
   **signed, logged fallback** to V2/V1 — never silent downgrade.

## Measured prototype

Reference simulation (`reference/stratum_v3_sim.py`, HMAC stand-in for
ML-DSA, ML-KEM sizes accounted): submit 106 B JSON → 62 B binary (−41.5%);
receipt 118 B (V1/V2 have none — that absence is the dispute hole);
1,000 shares → MMR 6 peaks; payout swap, duplicate, and stale epoch all
detected/blocked. Ada SPARK state machine: GNATprove level 2, 22/22 proved.

## Honest limits

Protocol design only. Pool adoption is the real barrier. Receipts add pool
signing load (batch-root signing per epoch is the scaling answer). No
probability gain: same hashes, same odds — V3 changes who can prove what,
not luck.

## Layout

- `spec/SPEC.md` — protocol specification draft
- `reference/` — simulation, results, test vectors
- `ada/` — SPARK state-machine contracts

## License

Apache License 2.0. See `LICENSE`. Defensive publication: this design is
published so anyone may implement it and no one may lock it up.

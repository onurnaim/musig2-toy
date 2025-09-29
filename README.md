
# musig2-toy

**Description:** Educational MuSig2-style Schnorr multisignature over secp256k1 using noble-secp256k1. Includes key aggregation, nonce aggregation, and partial signature combination — plus a CLI demo. NOT production-ready.

## Features
- Key aggregation `X = sum(s_i * H(L, X_i))` per MuSig2 key coefficients
- Nonce aggregation `R = R1 + R2 + ...` and challenge `e = H(X_tilde || R || m)`
- Partial signature creation/verification; final signature combine & verify
- Deterministic nonce derivation with domain separation (for demo)
- CLI to simulate 2-of-2 or n-of-n signing

> Security: This is a simplified, **educational** library. Real MuSig2 requires careful nonce handling (nonces must not be reused, preferably two-round protocol with commitments), robust hashing of transcripts, and side-channel protections. Do **not** use in production.

## Quickstart
```bash
npm i
npm run build
node apps/cli/dist/index.js --n 2 --msg "hello multisig"
```

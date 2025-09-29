
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';

const n = secp256k1.CURVE.n;
const G = secp256k1.ProjectivePoint.BASE;

export type Scalar = bigint;
export type Point = InstanceType<typeof secp256k1.ProjectivePoint>;
export type KeyPair = { secret: Scalar; pub: Point };
export type Nonce = { k: Scalar; R: Point };

export function mod(a: bigint, m: bigint = n) { const r = a % m; return r >= 0n ? r : r + m; }
export const bytes = (p: Point) => secp256k1.ProjectivePoint.fromHex(p.toHex()); // roundtrip helper (unused)
export const pointToHex = (p: Point) => p.toRawBytes(true);
export const hexToPoint = (hex: Uint8Array) => secp256k1.ProjectivePoint.fromHex(hex);

export function keyGen(secret?: Scalar): KeyPair {
  const s = secret ?? secp256k1.utils.randomPrivateKey().reduce((a,b)=> (a<<8n)+BigInt(b), 0n) % n;
  const pub = G.multiply(s);
  return { secret: s, pub };
}

function H(...parts: Uint8Array[]): Uint8Array { return sha256(concatBytes(...parts)); }
function Hbig(...parts: Uint8Array[]): bigint { return mod(bytesToBig(H(...parts))); }

function bytesToBig(b: Uint8Array): bigint {
  let x = 0n; for (const v of b) x = (x<<8n) + BigInt(v); return x % n;
}

export function encodePoint(p: Point): Uint8Array { return pointToHex(p); }

export function aggregatePubkeys(pubs: Point[]): {L: Uint8Array; coeffs: bigint[]; X_tilde: Point} {
  const enc = pubs.map(encodePoint);
  const L = H(...enc);
  const coeffs = enc.map(ei => Hbig(L, ei));
  // X_tilde = sum(ai * Xi)
  let X = secp256k1.ProjectivePoint.ZERO;
  for (let i=0;i<pubs.length;i++) X = X.add(pubs[i].multiply(coeffs[i]));
  return { L, coeffs, X_tilde: X };
}

export function nonceGen(secret: Scalar, msg: Uint8Array, aux: Uint8Array): Nonce {
  // Deterministic nonce: k = H("MuSig2/nonce", x, m, aux) mod n
  const xBytes = secp256k1.utils.numberToBytesBE(secret, 32);
  const k = Hbig(utf8ToBytes('MuSig2/nonce'), xBytes, msg, aux);
  const R = G.multiply(k);
  return { k, R };
}

export function aggregateNonces(nonces: Nonce[]): Point {
  let R = secp256k1.ProjectivePoint.ZERO;
  for (const n of nonces) R = R.add(n.R);
  return R;
}

export function challenge(Xt: Point, R: Point, msg: Uint8Array): bigint {
  return Hbig(utf8ToBytes('MuSig2/chal'), Xt.toRawBytes(true), R.toRawBytes(true), msg);
}

export function partialSign(secret: Scalar, ai: bigint, Ri: Nonce, R_agg: Point, e: bigint): bigint {
  // si = ki + ai*xi*e  (mod n)
  return mod(Ri.k + mod(ai * secret) * e);
}

export function partialVerify(pub: Point, ai: bigint, si: bigint, Ri: Point, Xt: Point, e: bigint): boolean {
  // si*G == Ri + e*ai*Xi
  const left = G.multiply(si);
  const right = Ri.add(pub.multiply(mod(ai*e)));
  return left.equals(right);
}

export function combinePartials(sis: bigint[]): bigint {
  return mod(sis.reduce((a,b)=>a+b, 0n));
}

export function verifyAggregate(sigS: bigint, R: Point, Xt: Point, msg: Uint8Array): boolean {
  const e = challenge(Xt, R, msg);
  // s*G == R + e*Xt
  const left = G.multiply(sigS);
  const right = R.add(Xt.multiply(e));
  return left.equals(right);
}

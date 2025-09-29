
#!/usr/bin/env node
import { keyGen, aggregatePubkeys, nonceGen, aggregateNonces, challenge, partialSign, partialVerify, combinePartials, verifyAggregate } from '@musig2/core';
import { utf8ToBytes } from '@noble/hashes/utils';

function parseArgs() {
  const args = process.argv.slice(2);
  const nIdx = args.indexOf('--n');
  const msgIdx = args.indexOf('--msg');
  const n = nIdx !== -1 ? parseInt(args[nIdx+1]) : 2;
  const msg = msgIdx !== -1 ? args[msgIdx+1] : 'hello musig';
  return { n, msg };
}

async function main() {
  const { n, msg } = parseArgs();
  const m = utf8ToBytes(msg);

  // 1) Keygen
  const keys = Array.from({length:n}, ()=> keyGen());
  const pubs = keys.map(k=>k.pub);
  const { L, coeffs, X_tilde } = aggregatePubkeys(pubs);

  // 2) Nonces
  const nonces = keys.map((k,i)=> nonceGen(k.secret, m, new Uint8Array([i+1])));
  const R = aggregateNonces(nonces);
  const e = challenge(X_tilde, R, m);

  // 3) Partial signatures
  const parts = keys.map((k,i)=> partialSign(k.secret, coeffs[i], nonces[i], R, e));

  // 4) Verify partials
  const okParts = parts.map((si,i)=> partialVerify(pubs[i], coeffs[i], si, nonces[i].R, X_tilde, e));
  const allOk = okParts.every(Boolean);

  // 5) Combine & verify aggregate
  const S = combinePartials(parts);
  const ok = verifyAggregate(S, R, X_tilde, m);

  console.log(JSON.stringify({
    n, msg,
    pubs: pubs.map(p=> Buffer.from(p.toRawBytes(true)).toString('hex')),
    coeffs: coeffs.map(c=> c.toString()),
    allPartialValid: allOk,
    aggregateValid: ok,
    signature: { R: Buffer.from(R.toRawBytes(true)).toString('hex'), S: S.toString() }
  }, null, 2));
}

main().catch(e=>{ console.error(e); process.exit(1); });

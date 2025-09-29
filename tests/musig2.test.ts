
import { describe, it, expect } from 'vitest';
import { keyGen, aggregatePubkeys, nonceGen, aggregateNonces, challenge, partialSign, partialVerify, combinePartials, verifyAggregate } from './packages/core/src/index';
import { utf8ToBytes } from '@noble/hashes/utils';

describe('musig2 toy', ()=> {
  it('signs & verifies', ()=> {
    const m = utf8ToBytes('test');
    const k1 = keyGen(); const k2 = keyGen();
    const pubs = [k1.pub, k2.pub];
    const { coeffs, X_tilde } = aggregatePubkeys(pubs);
    const n1 = nonceGen(k1.secret, m, new Uint8Array([1]));
    const n2 = nonceGen(k2.secret, m, new Uint8Array([2]));
    const R = aggregateNonces([n1,n2]);
    const e = challenge(X_tilde, R, m);
    const s1 = partialSign(k1.secret, coeffs[0], n1, R, e);
    const s2 = partialSign(k2.secret, coeffs[1], n2, R, e);
    expect(partialVerify(k1.pub, coeffs[0], s1, n1.R, X_tilde, e)).toBe(true);
    expect(partialVerify(k2.pub, coeffs[1], s2, n2.R, X_tilde, e)).toBe(true);
    const S = combinePartials([s1,s2]);
    expect(verifyAggregate(S, R, X_tilde, m)).toBe(true);
  });
});

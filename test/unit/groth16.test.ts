import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { FR_ORDER, G1, G2, g1Compress, g2Compress, g1FromCompressed, g2FromCompressed, bytesToHex } from '../../src/groth16/points';
import { proofFromCompressed, verificationKeyFromCompressed, verifyGroth16 } from '../../src/groth16/verify';
import { makeToyGroth16 } from '../helpers/toy-groth16';

describe('groth16 verifier (BLS12-381)', () => {
  const toy = makeToyGroth16();

  it('accepts a valid proof', () => {
    const { proof, publicInputs } = toy.prove(3n, 5n);
    assert.equal(publicInputs[0], 15n);
    assert.equal(verifyGroth16(toy.vk, proof, publicInputs), true);
  });

  it('accepts valid proofs with different witnesses and randomness', () => {
    for (const [a, b, r, s] of [
      [1n, 1n, 7n, 13n],
      [123456789n, 987654321n, 0x5555n, 0x7777n],
      [2n ** 200n, 3n, 1n, 2n],
    ] as const) {
      const { proof, publicInputs } = toy.prove(a, b, r, s);
      assert.equal(verifyGroth16(toy.vk, proof, publicInputs), true, `witness (${a}, ${b})`);
    }
  });

  it('rejects a proof against the wrong public input', () => {
    const { proof } = toy.prove(3n, 5n);
    assert.equal(verifyGroth16(toy.vk, proof, [16n]), false);
    assert.equal(verifyGroth16(toy.vk, proof, [0n]), false);
  });

  it('throws on non-canonical public inputs', () => {
    const { proof, publicInputs } = toy.prove(3n, 5n);
    assert.throws(() => verifyGroth16(toy.vk, proof, [publicInputs[0] + FR_ORDER]), /canonical Fr/);
    assert.throws(() => verifyGroth16(toy.vk, proof, [publicInputs[0] - FR_ORDER]), /canonical Fr/);
    assert.throws(() => verifyGroth16(toy.vk, proof, [-1n]), /canonical Fr/);
  });

  it('rejects tampered proof elements', () => {
    const { proof, publicInputs } = toy.prove(3n, 5n);
    assert.equal(verifyGroth16(toy.vk, { ...proof, a: proof.a.add(G1.BASE) }, publicInputs), false);
    assert.equal(verifyGroth16(toy.vk, { ...proof, b: proof.b.add(G2.BASE) }, publicInputs), false);
    assert.equal(verifyGroth16(toy.vk, { ...proof, c: proof.c.add(G1.BASE) }, publicInputs), false);
  });

  it('throws on identity proof elements and non-IC verification-key elements', () => {
    const { proof, publicInputs } = toy.prove(3n, 5n);
    assert.throws(() => verifyGroth16(toy.vk, { ...proof, a: G1.ZERO }, publicInputs), /proof\.a/);
    assert.throws(() => verifyGroth16(toy.vk, { ...proof, b: G2.ZERO }, publicInputs), /proof\.b/);
    assert.throws(() => verifyGroth16(toy.vk, { ...proof, c: G1.ZERO }, publicInputs), /proof\.c/);
    assert.throws(() => verifyGroth16({ ...toy.vk, alpha: G1.ZERO }, proof, publicInputs), /vk\.alpha/);
    assert.throws(() => verifyGroth16({ ...toy.vk, beta: G2.ZERO }, proof, publicInputs), /vk\.beta/);
    assert.throws(() => verifyGroth16({ ...toy.vk, gamma: G2.ZERO }, proof, publicInputs), /vk\.gamma/);
    assert.throws(() => verifyGroth16({ ...toy.vk, delta: G2.ZERO }, proof, publicInputs), /vk\.delta/);
  });

  it('rejects a proof from a different witness reusing the same public input', () => {
    // c = 15 both times, but the second proof is for (1, 15); swapping its
    // pieces into the first must fail.
    const p1 = toy.prove(3n, 5n);
    const p2 = toy.prove(1n, 15n);
    assert.equal(verifyGroth16(toy.vk, p2.proof, p2.publicInputs), true);
    assert.equal(
      verifyGroth16(toy.vk, { ...p1.proof, c: p2.proof.c }, p1.publicInputs),
      false,
    );
  });

  it('throws on a public-input count mismatch', () => {
    const { proof } = toy.prove(3n, 5n);
    assert.throws(() => verifyGroth16(toy.vk, proof, [1n, 2n]));
    assert.throws(() => verifyGroth16(toy.vk, proof, []));
  });

  it('round-trips proofs and VK through the compressed ZCash encoding (48/96 bytes)', () => {
    const { proof, publicInputs } = toy.prove(3n, 5n);

    const aBytes = g1Compress(proof.a);
    const bBytes = g2Compress(proof.b);
    const cBytes = g1Compress(proof.c);
    assert.equal(aBytes.length, 48);
    assert.equal(bBytes.length, 96);
    assert.equal(cBytes.length, 48);

    const proof2 = proofFromCompressed({
      piA: bytesToHex(aBytes),
      piB: bytesToHex(bBytes),
      piC: bytesToHex(cBytes),
    });
    assert.ok(proof2.a.equals(proof.a) && proof2.b.equals(proof.b) && proof2.c.equals(proof.c));

    const vk2 = verificationKeyFromCompressed({
      alpha: bytesToHex(g1Compress(toy.vk.alpha)),
      beta: bytesToHex(g2Compress(toy.vk.beta)),
      gamma: bytesToHex(g2Compress(toy.vk.gamma)),
      delta: bytesToHex(g2Compress(toy.vk.delta)),
      // IC[0] is the identity in the toy circuit; its compressed form is the
      // 48-byte infinity encoding (0xc0 0x00...).
      ic: toy.vk.ic.map((p) => bytesToHex(g1Compress(p))),
    });
    assert.equal(verifyGroth16(vk2, proof2, publicInputs), true);
  });

  it('parses compressed points strictly (wrong length, off-curve rejected)', () => {
    assert.throws(() => g1FromCompressed('00'.repeat(47)));
    assert.throws(() => g2FromCompressed('00'.repeat(95)));
    assert.throws(() => g1FromCompressed('ff'.repeat(48)));
    assert.throws(() => g1FromCompressed('zz'.repeat(48)));
  });
});

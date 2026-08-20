import { strict as assert } from 'node:assert';
import { copyFileSync, mkdtempSync, readFileSync } from 'node:fs';
import { request } from 'node:http';
import { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  assertDaypassSidecarTrustRoots,
  createDaypassSidecarServer,
  daypassPlutusV3ScriptHash,
  daypassPredicateDevArtifacts,
  daypassValidatorRegistryFromJson,
  loadDaypassValidatorRegistry,
  normalizeDaypassValidatorArtifact,
  validateDaypassTrustRoots,
} from '../../src';
import { daypassSetupArtifactPath, loadDaypassCrsSource } from '../../src/daypass/predicate';

const ARTIFACTS_DIR = join(__dirname, '../../artifacts');
const CRS_REGISTRY_PATH = join(ARTIFACTS_DIR, 'daypass-validator-registry.crs.json');

const VALUES = { capacityKwh: '75000' };

async function listen(server: ReturnType<typeof createDaypassSidecarServer>): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

describe('registry runtime validation', () => {
  it('rejects a registry entry whose scriptHash does not match blake2b-224(0x03 || cborHex)', () => {
    const vk = daypassPredicateDevArtifacts('lessOrEqual').verificationKeyHex;
    assert.throws(
      () => normalizeDaypassValidatorArtifact({ op: 'lessOrEqual', cborHex: 'deadbeef', scriptHash: 'aa'.repeat(28), vk }),
      /foreign hash/,
    );
  });

  it('accepts the committed CRS registry (self-consistent cborHex/scriptHash pairs)', () => {
    const registry = loadDaypassValidatorRegistry(CRS_REGISTRY_PATH);
    assert.ok(registry);
    for (const validator of registry.validators) {
      assert.equal(daypassPlutusV3ScriptHash(validator.cborHex), validator.scriptHash);
    }
  });
});

describe('trust-root consistency', () => {
  it('accepts the committed proving keys against the committed registry', () => {
    const registry = loadDaypassValidatorRegistry(CRS_REGISTRY_PATH);
    assert.ok(registry);
    validateDaypassTrustRoots(ARTIFACTS_DIR, registry);
  });

  it('rejects a registry whose VK belongs to a different setup than the proving keys', () => {
    const raw = JSON.parse(readFileSync(CRS_REGISTRY_PATH, 'utf8'));
    raw.validators = raw.validators.map((validator: any) => ({
      ...validator,
      vk: daypassPredicateDevArtifacts(validator.op, validator.treeVersion ?? 1).verificationKeyHex,
    }));
    const swapped = daypassValidatorRegistryFromJson(raw);
    assert.throws(() => validateDaypassTrustRoots(ARTIFACTS_DIR, swapped), /different trusted setups/);
  });

  it('rejects a CRS directory that lacks the setup artifact for a registry operator', () => {
    const registry = loadDaypassValidatorRegistry(CRS_REGISTRY_PATH);
    assert.ok(registry);
    const empty = mkdtempSync(join(tmpdir(), 'dayzero-empty-'));
    assert.throws(() => validateDaypassTrustRoots(empty, registry), /cannot read the CRS setup artifact/);
  });
});

describe('sidecar startup gating', () => {
  it('starts in crs mode when proving keys are configured and trust roots agree', () => {
    const registry = loadDaypassValidatorRegistry(CRS_REGISTRY_PATH);
    assert.equal(assertDaypassSidecarTrustRoots({ provingKeysDir: ARTIFACTS_DIR }, registry), 'crs');
  });

  it('hard-fails without proving keys in NODE_ENV=production', () => {
    assert.throws(
      () => assertDaypassSidecarTrustRoots({ nodeEnv: 'production' }),
      /refusing to start/,
    );
  });

  it('requires the explicit dev-prover opt-in outside production', () => {
    assert.throws(() => assertDaypassSidecarTrustRoots({}), /DAYZERO_ALLOW_DEV_PROVER/);
    assert.equal(assertDaypassSidecarTrustRoots({ allowDevProver: true }), 'dev');
  });
});

describe('sidecar HTTP hardening', () => {
  it('rejects oversized bodies with 413 and wrong content types with 415', async () => {
    const server = createDaypassSidecarServer({ maxBodyBytes: 1024 });
    try {
      const base = await listen(server);

      const oversized = await fetch(`${base}/commit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ values: VALUES, pad: 'x'.repeat(4096) }),
      });
      assert.equal(oversized.status, 413);

      const wrongType = await fetch(`${base}/commit`, {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: JSON.stringify({ values: VALUES }),
      });
      assert.equal(wrongType.status, 415);

      const ok = await fetch(`${base}/commit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({ values: VALUES }),
      });
      assert.equal(ok.status, 200);
    } finally {
      server.close();
    }
  });

  it('sheds /prove load beyond maxConcurrentProofs with 429', async () => {
    const server = createDaypassSidecarServer({ maxConcurrentProofs: 1 });
    try {
      const base = await listen(server);
      const body = JSON.stringify({ values: VALUES, sourceField: 'capacityKwh', threshold: '1', op: 'greaterOrEqual' });
      // The slot is taken as soon as the request headers reach the handler,
      // so an open request whose body has not finished streaming holds the
      // capacity deterministically (fetch would serialize over one socket).
      const start = (payload: string, end: boolean) => {
        const req = request(`${base}/prove`, {
          method: 'POST',
          agent: false,
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
        });
        const status = new Promise<number>((resolve, reject) => {
          req.on('response', (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode ?? 0));
          });
          req.on('error', reject);
        });
        if (end) req.end(payload); else req.write(payload);
        return { req, status };
      };

      const held = start(body.slice(0, 10), false);
      await new Promise((resolve) => setTimeout(resolve, 200));

      const shed = start(body, true);
      assert.equal(await shed.status, 429);

      held.req.end(body.slice(10));
      assert.equal(await held.status, 200);

      // capacity frees up again once the in-flight proof finishes
      const after = start(body, true);
      assert.equal(await after.status, 200);
    } finally {
      server.close();
    }
  });

  it('reports the registry operators on /health', async () => {
    const registry = loadDaypassValidatorRegistry(CRS_REGISTRY_PATH);
    const server = createDaypassSidecarServer({ validatorRegistry: registry });
    try {
      const base = await listen(server);
      const health = await (await fetch(`${base}/health`)).json() as any;
      assert.equal(health.operators.length, registry!.validators.length);
      for (const [i, validator] of registry!.validators.entries()) {
        assert.deepEqual(health.operators[i], { op: validator.op, scriptHash: validator.scriptHash, treeVersion: validator.treeVersion });
      }
    } finally {
      server.close();
    }
  });
});

describe('CRS source cache', () => {
  it('keys loaded proving sources by artifact directory, not just operator', () => {
    process.env.DAYZERO_PROVER_THREADS = '1'; // no worker pools in tests
    const dirA = mkdtempSync(join(tmpdir(), 'dayzero-crs-a-'));
    const dirB = mkdtempSync(join(tmpdir(), 'dayzero-crs-b-'));
    for (const dir of [dirA, dirB]) {
      copyFileSync(
        daypassSetupArtifactPath(ARTIFACTS_DIR, 'lessOrEqual'),
        daypassSetupArtifactPath(dir, 'lessOrEqual'),
      );
    }

    const fromA = loadDaypassCrsSource(dirA, 'lessOrEqual');
    const fromACached = loadDaypassCrsSource(dirA, 'lessOrEqual');
    const fromB = loadDaypassCrsSource(dirB, 'lessOrEqual');

    assert.equal(fromA, fromACached, 'same directory reuses the cached source');
    assert.notEqual(fromA, fromB, 'a different directory must load its own setup');
  });
});

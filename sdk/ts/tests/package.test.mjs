import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const sdkDir = dirname(dirname(fileURLToPath(import.meta.url)));
const npmCli = process.env.npm_execpath;
function npm(args, cwd) {
  assert.ok(npmCli, 'Run this test via npm test');
  return execFileSync(process.execPath, [npmCli, ...args], {
    cwd, encoding: 'utf8', env: { ...process.env, npm_config_loglevel: 'silent' },
  });
}

function packMetadata(output) {
  const result = JSON.parse(output);
  const packageName = '@scopegate/sdk';
  let metadata;
  if (Array.isArray(result)) {
    assert.equal(result.length, 1, 'npm pack must describe exactly one package');
    metadata = result[0];
    assert.equal(metadata?.name, packageName, 'npm pack returned an unexpected package');
  } else {
    assert.ok(result && typeof result === 'object' && Object.hasOwn(result, packageName),
      'npm pack did not describe the SDK package');
    assert.equal(Object.keys(result).length, 1, 'npm pack must describe exactly one package');
    metadata = result[packageName];
    assert.ok(metadata?.name === undefined || metadata.name === packageName,
      'npm pack returned an unexpected package');
  }
  assert.ok(metadata && Array.isArray(metadata.files) &&
    metadata.files.every(file => typeof file?.path === 'string') &&
    typeof metadata.filename === 'string' && metadata.filename.length > 0,
  'npm pack returned invalid file metadata');
  return metadata;
}

const packedFixture = {
  name: '@scopegate/sdk',
  filename: 'scopegate-sdk-0.0.1-dev.tgz',
  files: [{ path: 'dist/index.js' }, { path: 'dist/index.d.ts' }],
};

test('pack metadata accepts a single array record', () => {
  assert.deepEqual(packMetadata(JSON.stringify([packedFixture])), packedFixture);
});

test('pack metadata accepts a package-keyed object', () => {
  assert.deepEqual(packMetadata(JSON.stringify({ '@scopegate/sdk': packedFixture })), packedFixture);
  const { name, ...unnamed } = packedFixture;
  assert.deepEqual(packMetadata(JSON.stringify({ '@scopegate/sdk': unnamed })), unnamed);
});

test('pack metadata rejects missing or malformed package records', () => {
  for (const response of [[], [packedFixture, packedFixture], {}, { other: packedFixture },
    { '@scopegate/sdk': {} }, [{ ...packedFixture, name: 'other' }], null]) {
    assert.throws(() => packMetadata(JSON.stringify(response)), /npm pack/);
  }
});

test('packed SDK contains built ESM/declarations and imports in a clean Node project', () => {
  const root = mkdtempSync(join(tmpdir(), 'scopegate-sdk-pack-'));
  try {
    const packDir = join(root, 'pack');
    const consumer = join(root, 'consumer');
    mkdirSync(packDir);
    mkdirSync(consumer);

    const check = packMetadata(npm(['pack', '--dry-run', '--json'], sdkDir));
    const paths = check.files.map(file => file.path);
    assert.ok(paths.includes('dist/index.js'));
    assert.ok(paths.includes('dist/index.d.ts'));
    assert.ok(!paths.some(path => path.startsWith('src/') || path.startsWith('tests/')));

    const packed = packMetadata(npm(['pack', '--json', '--pack-destination', packDir], sdkDir));
    assert.deepEqual(packed.files.map(file => file.path), paths);

    writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
    npm(['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', join(packDir, packed.filename)], consumer);

    const installed = join(consumer, 'node_modules', '@scopegate', 'sdk');
    assert.ok(existsSync(join(installed, 'dist/index.d.ts')));
    assert.ok(!existsSync(join(installed, 'src')));
    assert.ok(!existsSync(join(consumer, 'node_modules', 'typescript')));

    writeFileSync(join(consumer, 'smoke.mjs'), `
      import assert from 'node:assert/strict';
      import { ScopeGateClient, ScopeGateError, VERSION } from '@scopegate/sdk';
      const client = new ScopeGateClient({
        baseUrl: 'http://localhost:8080',
        fetchImpl: async () => new Response(JSON.stringify({ status: 'ok', body: { ok: true } }), { headers: { 'content-type': 'application/json' } })
      });
      assert.equal(typeof VERSION, 'string');
      assert.equal(typeof ScopeGateError, 'function');
      assert.deepEqual(await client.health(), { ok: true });
    `);
    execFileSync(process.execPath, ['smoke.mjs'], { cwd: consumer, stdio: 'pipe' });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

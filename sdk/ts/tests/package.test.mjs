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

test('packed SDK contains built ESM/declarations and imports in a clean Node project', () => {
  const root = mkdtempSync(join(tmpdir(), 'scopegate-sdk-pack-'));
  try {
    const packDir = join(root, 'pack');
    const consumer = join(root, 'consumer');
    mkdirSync(packDir);
    mkdirSync(consumer);

    const check = JSON.parse(npm(['pack', '--dry-run', '--json'], sdkDir))[0];
    const paths = check.files.map(file => file.path);
    assert.ok(paths.includes('dist/index.js'));
    assert.ok(paths.includes('dist/index.d.ts'));
    assert.ok(!paths.some(path => path.startsWith('src/') || path.startsWith('tests/')));

    const packed = JSON.parse(npm(['pack', '--json', '--pack-destination', packDir], sdkDir))[0];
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

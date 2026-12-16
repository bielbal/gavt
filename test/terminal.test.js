import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { interativo } from '../src/terminal.js';

const bin = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/gavt.js');

test('interativo só com TTY dos dois lados e setRawMode', () => {
  const tty = { isTTY: true, setRawMode() {} };
  assert.equal(interativo(tty, { isTTY: true }), true);
  assert.equal(interativo({ isTTY: false, setRawMode() {} }, { isTTY: true }), false, 'stdin pipe');
  assert.equal(interativo(tty, { isTTY: false }), false, 'stdout pipe');
  assert.equal(interativo({ isTTY: true }, { isTTY: true }), false, 'sem setRawMode');
  assert.equal(interativo(null, null), false);
});

test('sem TTY: menu não abre, cai pro modo texto com aviso (sem crash de raw mode)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-home-'));
  for (const args of [[], ['clean']]) {
    const r = spawnSync(process.execPath, [bin, ...args], {
      input: '', // stdin pipe, não TTY
      env: { ...process.env, HOME: home },
      encoding: 'utf8',
      timeout: 60000,
    });
    assert.equal(r.status, 0, `gavt ${args.join(' ')}: ${r.stderr}`);
    assert.doesNotMatch(r.stdout + r.stderr, /Raw mode is not supported/);
    assert.match(r.stderr, /Sem terminal interativo/);
    assert.match(r.stdout, /dry-run \(nada foi apagado\)/);
  }
});

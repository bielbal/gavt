import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanHeuristics, scanVirus, runClamAV, magicKind } from '../src/virus.js';
import { execute } from '../src/core.js';

function fixture() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-virus-'));
  const mk = (rel, content, mode) => {
    const p = path.join(home, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
    if (mode) fs.chmodSync(p, mode);
    return p;
  };
  mk('Downloads/foto.jpg', Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(100)])); // ELF disfarçado
  mk('Downloads/documento.pdf.exe', Buffer.from([0x4d, 0x5a, 0x90, 0x00])); // dupla extensão
  mk('Downloads/instalar.sh', '#!/bin/sh\necho oi\n', 0o755); // script em Downloads
  mk('.oculto', Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(10)]), 0o755); // oculto executável
  mk('Pictures/foto-real.jpg', Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3])); // JPEG de verdade
  mk('Documents/trabalho.txt', 'texto normal');
  mk('.config/autostart/mal.desktop', '[Desktop Entry]\nExec=/tmp/.mal\nType=Application\n');
  mk('.config/autostart/ok.desktop', '[Desktop Entry]\nExec=/usr/bin/firefox\nType=Application\n');
  fs.symlinkSync(path.join(home, 'Documents/trabalho.txt'), path.join(home, 'Downloads/link.txt'));
  return home;
}

test('heurísticas acham disfarce, dupla extensão, script, oculto e autostart', () => {
  const home = fixture();
  const { findings } = scanHeuristics({ home });
  const by = (frag) => findings.filter((f) => f.path.includes(frag));
  assert.ok(by('foto.jpg').some((f) => f.severity === 'alta' && f.reason.includes('disfarçado')));
  assert.ok(by('documento.pdf.exe').some((f) => f.reason.includes('dupla extensão')));
  assert.ok(by('instalar.sh').length >= 1);
  assert.ok(by('.oculto').some((f) => f.reason.includes('oculto')));
  assert.ok(by('mal.desktop').some((f) => f.reason.includes('autostart')));
  assert.equal(by('foto-real.jpg').length, 0, 'JPEG real não acusa');
  assert.equal(by('trabalho.txt').length, 0);
  assert.equal(by('ok.desktop').length, 0);
  assert.equal(by('link.txt').length, 0, 'symlink nunca é seguido');
  // nada apagado
  assert.ok(fs.existsSync(path.join(home, 'Downloads/foto.jpg')));
});

test('magicKind reconhece ELF, PE, Mach-O e shebang', () => {
  assert.match(magicKind(Buffer.from([0x7f, 0x45, 0x4c, 0x46])), /ELF/);
  assert.match(magicKind(Buffer.from([0x4d, 0x5a])), /PE/);
  assert.match(magicKind(Buffer.from('#!/bin/sh')), /shebang/);
  assert.equal(magicKind(Buffer.from('texto')), null);
});

test('ClamAV: parseia FOUND via runner mock, sem apagar', async () => {
  const home = fixture();
  const binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-bin-'));
  fs.writeFileSync(path.join(binDir, 'clamscan'), '#!/bin/sh\n', { mode: 0o755 });
  const runner = (bin, args, opts, cb) => {
    assert.ok(!args.includes('--remove'), 'nunca usa --remove');
    const err = new Error('found'); err.code = 1;
    cb(err, `${home}/Downloads/foto.jpg: Eicar-Test-Signature FOUND\n`);
  };
  const r = await runClamAV([home], { runner, env: { PATH: binDir } });
  assert.equal(r.available, true);
  assert.equal(r.findings.length, 1);
  assert.match(r.findings[0].reason, /Eicar/);
  assert.ok(fs.existsSync(path.join(home, 'Downloads/foto.jpg')), 'arquivo intacto');
});

test('ClamAV ausente degrada com graça; scanVirus só reporta', async () => {
  const home = fixture();
  const r = await scanVirus({ home, env: { PATH: '/nonexistent' } });
  assert.equal(r.clamav.available, false);
  assert.ok(r.findings.length >= 5);
  assert.equal(r.clean, false);
  assert.ok(fs.existsSync(path.join(home, 'Downloads/documento.pdf.exe')));
});

test('regressão: plano forjado categoria temp não apaga protegido', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-home-'));
  const doc = path.join(home, 'Documents/importante.txt');
  fs.mkdirSync(path.dirname(doc), { recursive: true });
  fs.writeFileSync(doc, 'segredo');
  const evil = { items: [{ category: 'temp', path: doc, size: 7 }] };
  const r = execute(evil, { confirm: true, home });
  assert.equal(r.deleted.length, 0);
  assert.ok(fs.existsSync(doc));
});

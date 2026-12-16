import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan, execute, isProtected, formatBytes } from '../src/core.js';
import { installSteps } from '../src/installer.js';

const DAY = 86400000;
function fixture() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-home-'));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-tmp-'));
  const mk = (rel, content = 'x'.repeat(100), ageDays = 0) => {
    const p = path.join(home, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
    if (ageDays) { const t = new Date(Date.now() - ageDays * DAY); fs.utimesSync(p, t, t); }
    return p;
  };
  mk('.cache/app/blob.bin', 'c'.repeat(5000));
  mk('.local/share/Trash/files/lixo.txt', 'l'.repeat(2000));
  mk('.npm/_logs/old.log', 'log'.repeat(1000), 10);
  mk('Downloads/velho.zip', 'z'.repeat(3000), 40);
  mk('Downloads/novo.zip', 'z'.repeat(3000), 1);
  mk('Pictures/foto.png', 'p'.repeat(6000));
  mk('Pictures/foto-copia.png', 'p'.repeat(6000)); // duplicada
  const grande = mk('Pictures/grande.jpg', 'g');
  fs.truncateSync(grande, 6 * 1024 * 1024); // esparso: 6 MB sem ocupar disco
  mk('Documents/importante.txt', 'segredo');
  mk('.ssh/id_ed25519', 'chave');
  const nm = path.join(home, 'workspace/proj/node_modules/pkg/index.js');
  fs.mkdirSync(path.dirname(nm), { recursive: true });
  fs.writeFileSync(nm, 'n'.repeat(4000));
  const old = new Date(Date.now() - 40 * DAY);
  fs.utimesSync(path.join(home, 'workspace/proj/node_modules'), old, old);
  const tmpFile = path.join(tmp, 'temp-velho');
  fs.writeFileSync(tmpFile, 't'.repeat(1000));
  fs.utimesSync(tmpFile, new Date(Date.now() - 2 * DAY), new Date(Date.now() - 2 * DAY));
  return { home, tmp };
}

test('scan monta dry-run sem apagar nada', () => {
  const { home, tmp } = fixture();
  const plan = scan({ home, tmpDir: tmp });
  assert.ok(plan.total > 0);
  assert.ok(plan.byCategory.cache.items.length >= 1);
  assert.ok(plan.byCategory.trash.items.length >= 1);
  assert.ok(plan.byCategory.downloads.items.some((i) => i.path.endsWith('velho.zip')));
  assert.ok(!plan.items.some((i) => i.path.endsWith('novo.zip')), 'download novo fica');
  assert.ok(plan.byCategory.images.items.some((i) => i.reason.includes('duplicada')));
  assert.ok(plan.byCategory.images.items.some((i) => i.path.endsWith('grande.jpg')));
  assert.ok(plan.byCategory.node_modules.items.length >= 1);
  assert.ok(plan.byCategory.temp.items.length >= 1);
  // nada apagado
  assert.ok(fs.existsSync(path.join(home, '.cache/app/blob.bin')));
});

test('protegido nunca entra no plano', () => {
  const { home, tmp } = fixture();
  const plan = scan({ home, tmpDir: tmp });
  assert.ok(!plan.items.some((i) => i.path.includes('Documents')));
  assert.ok(!plan.items.some((i) => i.path.includes('.ssh')));
  assert.equal(isProtected('/etc/passwd', { home }), true);
  assert.equal(isProtected(path.join(home, '.ssh/id_ed25519'), { home }), true);
  assert.equal(isProtected(path.join(home, 'Documents/x.txt'), { home }), true);
  assert.equal(isProtected(home, { home }), true);
});

test('execute sem confirm não apaga (dry-run)', () => {
  const { home, tmp } = fixture();
  const plan = scan({ home, tmpDir: tmp });
  const r = execute(plan, { home });
  assert.equal(r.deleted.length, 0);
  assert.ok(fs.existsSync(path.join(home, '.cache/app/blob.bin')));
});

test('execute com confirm apaga só categorias aprovadas', () => {
  const { home, tmp } = fixture();
  const plan = scan({ home, tmpDir: tmp });
  const r = execute(plan, { confirm: true, home, categories: ['cache', 'trash'] });
  assert.ok(r.freed > 0);
  assert.ok(!fs.existsSync(path.join(home, '.cache/app')));
  assert.ok(fs.existsSync(path.join(home, 'Downloads/velho.zip')), 'categoria não aprovada fica');
  assert.ok(fs.existsSync(path.join(home, 'Documents/importante.txt')));
});

test('symlink nunca é seguido nem apagado', () => {
  const { home, tmp } = fixture();
  const target = path.join(home, 'Documents/importante.txt');
  fs.symlinkSync(target, path.join(home, '.cache/link-protegido'));
  const plan = scan({ home, tmpDir: tmp });
  assert.ok(!plan.items.some((i) => i.path.endsWith('link-protegido')));
  execute(plan, { confirm: true, home });
  assert.ok(fs.existsSync(target), 'alvo do symlink intacto');
});

test('plano adulterado com caminho protegido é recusado na execução', () => {
  const { home } = fixture();
  const evil = { items: [{ category: 'cache', path: path.join(home, 'Documents/importante.txt'), size: 7 }] };
  const r = execute(evil, { confirm: true, home });
  assert.equal(r.deleted.length, 0);
  assert.ok(fs.existsSync(path.join(home, 'Documents/importante.txt')));
});

test('instalador cria comando e PATH em HOME temporário', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-inst-'));
  for (const s of installSteps(home)) s.run();
  assert.ok(fs.existsSync(path.join(home, '.local/bin/gavt')));
  assert.ok(fs.readFileSync(path.join(home, '.bashrc'), 'utf8').includes('.local/bin'));
  // rodar de novo não duplica PATH
  for (const s of installSteps(home)) s.run();
  const rc = fs.readFileSync(path.join(home, '.bashrc'), 'utf8');
  assert.equal(rc.split('.local/bin').length - 1, 1);
});

test('formatBytes', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatBytes(5 * 1024 * 1024), '5.0 MB');
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { updateGavt, compareVersions, UpdateError } from '../src/update.js';
import { currentVersion } from '../src/installer.js';

const tmpHome = () => fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-upd-'));
const bump = (v) => v.replace(/(\d+)$/, (n) => String(Number(n) + 1));

// Servidor local que finge ser o repo: /package.json + /gavt.tar.gz.
async function fakeRepo({ version, tarball = null, pkgName = 'gavt' }) {
  const hits = { pkg: 0, tar: 0 };
  const server = http.createServer((req, res) => {
    if (req.url === '/package.json') {
      hits.pkg++;
      res.end(JSON.stringify({ name: pkgName, version }));
    } else if (req.url === '/gavt.tar.gz') {
      hits.tar++;
      if (tarball) res.end(tarball); else { res.statusCode = 404; res.end('não'); }
    } else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { hits, versionUrl: `${base}/package.json`, tarballUrl: `${base}/gavt.tar.gz`,
    close: () => server.close() };
}

// Tarball de uma "versão nova" mínima e válida (sem dependências).
function fakeTarball(version) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-pkg-'));
  const root = path.join(dir, 'gavt-main');
  fs.mkdirSync(path.join(root, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.writeFileSync(path.join(root, 'package.json'),
    JSON.stringify({ name: 'gavt', version, type: 'module' }));
  fs.writeFileSync(path.join(root, 'bin/gavt.js'),
    `#!/usr/bin/env node\nconsole.log('gavt ${version}');\n`);
  fs.writeFileSync(path.join(root, 'src/novo.js'), '// código novo');
  const file = path.join(dir, 'gavt.tar.gz');
  execFileSync('tar', ['-czf', file, '-C', dir, 'gavt-main']);
  return fs.readFileSync(file);
}

// Instalação antiga + dados que não podem ser tocados.
function oldInstall(home) {
  const dest = path.join(home, '.local/share/gavt');
  fs.mkdirSync(path.join(dest, 'src'), { recursive: true });
  fs.mkdirSync(path.join(dest, 'bin'), { recursive: true });
  fs.writeFileSync(path.join(dest, 'package.json'),
    JSON.stringify({ name: 'gavt', version: currentVersion() }));
  fs.writeFileSync(path.join(dest, 'src/velho.js'), 'código antigo');
  fs.writeFileSync(path.join(dest, 'meu-arquivo.txt'), 'não apaga');
  fs.mkdirSync(path.join(home, '.config/gavt'), { recursive: true });
  fs.writeFileSync(path.join(home, '.config/gavt/dados.txt'), 'meus dados');
  fs.mkdirSync(path.join(home, 'Documents'), { recursive: true });
  fs.writeFileSync(path.join(home, 'Documents/importante.txt'), 'segredo');
  return dest;
}

test('compareVersions ordena x.y.z e recusa inválida', () => {
  assert.equal(compareVersions('0.3.2', '0.3.3'), -1);
  assert.equal(compareVersions('0.3.3', '0.3.3'), 0);
  assert.equal(compareVersions('1.0.0', '0.9.9'), 1);
  assert.equal(compareVersions('v1', '1.0.0'), null);
});

test('já atualizado: não baixa o tarball nem mexe na instalação', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  const repo = await fakeRepo({ version: currentVersion() });
  try {
    const r = await updateGavt({ home, versionUrl: repo.versionUrl, tarballUrl: repo.tarballUrl });
    assert.equal(r.updated, false);
    assert.equal(r.oldVersion, currentVersion());
    assert.equal(repo.hits.tar, 0, 'sem download quando já está na nova');
    assert.ok(fs.existsSync(path.join(dest, 'src/velho.js')), 'instalação intacta');
  } finally { repo.close(); }
});

test('update troca a versão, limpa o velho e preserva dados', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  const nova = bump(currentVersion());
  const repo = await fakeRepo({ version: nova, tarball: fakeTarball(nova) });
  try {
    const r = await updateGavt({ home, versionUrl: repo.versionUrl, tarballUrl: repo.tarballUrl });
    assert.deepEqual([r.oldVersion, r.newVersion, r.updated], [currentVersion(), nova, true]);
    assert.ok(!fs.existsSync(path.join(dest, 'src/velho.js')), 'arquivo da versão antiga removido');
    assert.ok(fs.existsSync(path.join(dest, 'src/novo.js')), 'código novo no lugar');
    assert.equal(fs.readFileSync(path.join(dest, 'meu-arquivo.txt'), 'utf8'), 'não apaga');
    assert.equal(fs.readFileSync(path.join(home, '.config/gavt/dados.txt'), 'utf8'), 'meus dados');
    assert.equal(fs.readFileSync(path.join(home, 'Documents/importante.txt'), 'utf8'), 'segredo');
    assert.equal(fs.readlinkSync(path.join(home, '.local/bin/gavt')), path.join(dest, 'bin/gavt.js'));
    const out = execFileSync(path.join(home, '.local/bin/gavt'), ['--version'], { encoding: 'utf8' });
    assert.equal(out.trim(), `gavt ${nova}`);
    const leftovers = fs.readdirSync(path.join(home, '.local/share')).filter((n) => n.startsWith('.gavt-'));
    assert.deepEqual(leftovers, [], 'sem pasta temporária sobrando');
  } finally { repo.close(); }
});

test('--check só confere: anuncia a nova sem baixar nem trocar', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  const nova = bump(currentVersion());
  const repo = await fakeRepo({ version: nova, tarball: fakeTarball(nova) });
  try {
    const r = await updateGavt({ home, checkOnly: true,
      versionUrl: repo.versionUrl, tarballUrl: repo.tarballUrl });
    assert.equal(r.available, true);
    assert.equal(r.updated, false);
    assert.equal(repo.hits.tar, 0);
    assert.ok(fs.existsSync(path.join(dest, 'src/velho.js')));
  } finally { repo.close(); }
});

test('download corrompido: erro com correção e instalação antiga intacta', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  const repo = await fakeRepo({ version: bump(currentVersion()), tarball: Buffer.from('não é tar') });
  try {
    await assert.rejects(
      updateGavt({ home, versionUrl: repo.versionUrl, tarballUrl: repo.tarballUrl }),
      (e) => e instanceof UpdateError && /corrompido/i.test(e.message) && !!e.hint);
    assert.ok(fs.existsSync(path.join(dest, 'src/velho.js')), 'antiga intacta');
    assert.equal(fs.readFileSync(path.join(home, '.config/gavt/dados.txt'), 'utf8'), 'meus dados');
  } finally { repo.close(); }
});

test('pacote que não é o gavt / versão trocada: recusado sem tocar nada', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  const nova = bump(currentVersion());
  // Tarball válido, mas de outra versão que a anunciada.
  const repo = await fakeRepo({ version: nova, tarball: fakeTarball(bump(nova)) });
  try {
    await assert.rejects(
      updateGavt({ home, versionUrl: repo.versionUrl, tarballUrl: repo.tarballUrl }),
      (e) => e instanceof UpdateError && /não são o gavt/i.test(e.message));
    assert.ok(fs.existsSync(path.join(dest, 'src/velho.js')));
  } finally { repo.close(); }
});

test('sem internet / repo fora: erro claro, nada alterado', async () => {
  const home = tmpHome();
  const dest = oldInstall(home);
  await assert.rejects(
    updateGavt({ home, versionUrl: 'https://127.0.0.1:1/package.json',
      tarballUrl: 'https://127.0.0.1:1/gavt.tar.gz' }),
    (e) => e instanceof UpdateError && /internet/i.test(e.hint));
  assert.ok(fs.existsSync(path.join(dest, 'src/velho.js')));
});

test('http fora de localhost é recusado (só https)', async () => {
  const home = tmpHome();
  await assert.rejects(
    updateGavt({ home, versionUrl: 'http://exemplo.com/package.json',
      tarballUrl: 'http://exemplo.com/gavt.tar.gz' }),
    (e) => e instanceof UpdateError && /só https/i.test(e.message));
});

test('destino perigoso é recusado antes de baixar', async () => {
  const home = tmpHome();
  await assert.rejects(
    updateGavt({ home, dest: home, versionUrl: 'https://127.0.0.1:1/package.json',
      tarballUrl: 'https://127.0.0.1:1/gavt.tar.gz' }),
    (e) => e instanceof UpdateError && /Destino inválido/i.test(e.message));
});

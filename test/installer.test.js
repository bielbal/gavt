import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { installSteps, runInstall, detectOldVersion, errorHint, BIN_SRC } from '../src/installer.js';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpHome = () => fs.mkdtempSync(path.join(os.tmpdir(), 'gavt-inst-'));

test('runInstall mostra progresso passo a passo e instala', async () => {
  const home = tmpHome();
  const events = [];
  await runInstall({ home, onProgress: (e) => events.push(`${e.status}:${e.step.id}`) });
  assert.deepEqual(events.filter((e) => e.startsWith('done:')),
    ['done:node', 'done:old', 'done:link', 'done:path', 'done:verify']);
  assert.equal(fs.readlinkSync(path.join(home, '.local/bin/gavt')), BIN_SRC);
  assert.ok(fs.readFileSync(path.join(home, '.bashrc'), 'utf8').includes('.local/bin'));
});

test('atualizar limpa comando antigo quebrado sem tocar dados', async () => {
  const home = tmpHome();
  // Instalação antiga + dados do usuário que não podem ser tocados.
  const dest = path.join(home, '.local/share/gavt');
  fs.mkdirSync(path.join(dest, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dest, 'package.json'), JSON.stringify({ name: 'gavt', version: '0.1.0' }));
  fs.mkdirSync(path.join(home, '.local/bin'), { recursive: true });
  fs.symlinkSync(path.join(dest, 'bin/nao-existe-mais.js'), path.join(home, '.local/bin/gavt'));
  fs.mkdirSync(path.join(home, '.config/gavt'), { recursive: true });
  fs.writeFileSync(path.join(home, '.config/gavt/dados.txt'), 'meus dados');
  fs.mkdirSync(path.join(home, 'Documents'), { recursive: true });
  fs.writeFileSync(path.join(home, 'Documents/importante.txt'), 'segredo');
  // PATH duplicado por instalações repetidas.
  fs.writeFileSync(path.join(home, '.bashrc'),
    'export PATH="$HOME/.local/bin:$PATH"\nexport PATH="$HOME/.local/bin:$PATH"\n');

  assert.equal(detectOldVersion(home), '0.1.0');
  await runInstall({ home });

  assert.equal(fs.readlinkSync(path.join(home, '.local/bin/gavt')), BIN_SRC, 'comando aponta pra versão nova');
  assert.equal(fs.readFileSync(path.join(home, '.config/gavt/dados.txt'), 'utf8'), 'meus dados');
  assert.equal(fs.readFileSync(path.join(home, 'Documents/importante.txt'), 'utf8'), 'segredo');
  const rc = fs.readFileSync(path.join(home, '.bashrc'), 'utf8');
  assert.equal(rc.split('.local/bin').length - 1, 1, 'PATH sem duplicar');
});

test('arquivo comum no lugar do comando vira backup, nunca é apagado', async () => {
  const home = tmpHome();
  fs.mkdirSync(path.join(home, '.local/bin'), { recursive: true });
  fs.writeFileSync(path.join(home, '.local/bin/gavt'), 'script do usuário');
  await runInstall({ home });
  assert.equal(fs.readFileSync(path.join(home, '.local/bin/gavt.antes-do-gavt'), 'utf8'), 'script do usuário');
  assert.equal(fs.readlinkSync(path.join(home, '.local/bin/gavt')), BIN_SRC);
});

test('errorHint dá a correção por tipo de erro', () => {
  assert.match(errorHint({ code: 'EACCES' }, 'link'), /permissão/i);
  assert.match(errorHint({ code: 'ENOSPC' }, 'link'), /[Dd]isco cheio/);
  assert.match(errorHint(new Error('x'), 'verify'), /--version/);
  assert.match(errorHint(new Error('x'), 'node'), /Node 18/);
});

test('install.sh em HOME temporário: instala, limpa o velho, preserva dados', () => {
  const home = tmpHome();
  const dest = path.join(home, '.local/share/gavt');
  // Versão antiga com arquivo que não existe mais na nova + dado do usuário.
  fs.mkdirSync(path.join(dest, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dest, 'package.json'), JSON.stringify({ name: 'gavt', version: '0.1.0' }));
  fs.writeFileSync(path.join(dest, 'src/velho.js'), 'código antigo');
  fs.writeFileSync(path.join(dest, 'meu-arquivo.txt'), 'não apaga');
  fs.mkdirSync(path.join(home, '.config/gavt'), { recursive: true });
  fs.writeFileSync(path.join(home, '.config/gavt/dados.txt'), 'meus dados');
  fs.mkdirSync(path.join(home, 'Documents'), { recursive: true });
  fs.writeFileSync(path.join(home, 'Documents/importante.txt'), 'segredo');

  const env = { ...process.env, HOME: home, NO_COLOR: '1' };
  delete env.GAVT_HOME;
  const out = execFileSync('sh', [path.join(repo, 'install.sh')], { env, encoding: 'utf8', timeout: 180000 });

  assert.match(out, /\[1\/6\]/);
  assert.match(out, /Atualizado: v0\.1\.0 → v/);
  assert.ok(!fs.existsSync(path.join(dest, 'src/velho.js')), 'arquivo da versão antiga removido');
  assert.equal(fs.readFileSync(path.join(dest, 'meu-arquivo.txt'), 'utf8'), 'não apaga', 'dado na pasta preservado');
  assert.equal(fs.readFileSync(path.join(home, '.config/gavt/dados.txt'), 'utf8'), 'meus dados');
  assert.equal(fs.readFileSync(path.join(home, 'Documents/importante.txt'), 'utf8'), 'segredo');
  const version = execFileSync(path.join(home, '.local/bin/gavt'), ['--version'], { env, encoding: 'utf8' });
  assert.match(version, /^gavt \d+\.\d+\.\d+/);
  // Nenhuma pasta temporária de instalação sobrou.
  const leftovers = fs.readdirSync(path.join(home, '.local/share')).filter((n) => n.startsWith('.gavt-'));
  assert.deepEqual(leftovers, []);

  // Rodar de novo (atualizar) continua funcionando e não duplica PATH.
  execFileSync('sh', [path.join(repo, 'install.sh')], { env, encoding: 'utf8', timeout: 180000 });
  const rc = fs.readFileSync(path.join(home, '.bashrc'), 'utf8');
  assert.equal(rc.split('.local/bin').length - 1, 1);
});

test('install.sh --uninstall remove só o gavt e a linha de PATH dele', () => {
  const home = tmpHome();
  const env = { ...process.env, HOME: home, NO_COLOR: '1' };
  delete env.GAVT_HOME;
  execFileSync('sh', [path.join(repo, 'install.sh')], { env, encoding: 'utf8', timeout: 180000 });
  fs.mkdirSync(path.join(home, '.config/gavt'), { recursive: true });
  fs.writeFileSync(path.join(home, '.config/gavt/dados.txt'), 'meus dados');
  fs.appendFileSync(path.join(home, '.bashrc'), 'alias meu="echo oi"\n');

  execFileSync('sh', [path.join(repo, 'install.sh'), '--uninstall'], { env, encoding: 'utf8' });
  assert.ok(!fs.existsSync(path.join(home, '.local/share/gavt')));
  assert.ok(!fs.existsSync(path.join(home, '.local/bin/gavt')));
  assert.equal(fs.readFileSync(path.join(home, '.config/gavt/dados.txt'), 'utf8'), 'meus dados');
  const rc = fs.readFileSync(path.join(home, '.bashrc'), 'utf8');
  assert.ok(!rc.includes('.local/bin'), 'linha de PATH do gavt removida');
  assert.ok(rc.includes('alias meu'), 'resto do .bashrc intacto');
});

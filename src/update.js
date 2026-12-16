// gavt update — baixa a versão nova do repo bielbal/gavt e troca a
// instalação antiga pela nova, limpando os arquivos velhos do próprio
// gavt sem tocar nos dados do usuário (~/.config/gavt, Documentos, e o
// que não é arquivo do gavt dentro da pasta de instalação).
//
// Segurança (mesmas travas do install.sh):
// - só https (http só pra localhost, usado em teste);
// - tarball com caminho absoluto, `../`, symlink ou hardlink é recusado
//   antes de extrair;
// - o pacote precisa se chamar "gavt" e trazer a versão anunciada;
// - monta tudo numa pasta temporária ao lado e só troca no final:
//   se algo falhar no meio, a instalação antiga continua intacta.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { currentVersion, installDir } from './installer.js';

const execFileP = promisify(execFile);

export const VERSION_URL = 'https://raw.githubusercontent.com/bielbal/gavt/main/package.json';
export const TARBALL_URL = 'https://codeload.github.com/bielbal/gavt/tar.gz/refs/heads/main';
const MAX_VERSION_BYTES = 64 * 1024;
const MAX_TARBALL_BYTES = 32 * 1024 * 1024;
// Arquivos que são do gavt: na troca, os da versão antiga somem.
// Qualquer outra coisa dentro da pasta é do usuário e é preservada.
const GAVT_FILES = new Set(['package.json', 'package-lock.json', 'bin', 'src', 'node_modules', 'README.md', 'LICENSE']);
const PATH_LINE = 'export PATH="$HOME/.local/bin:$PATH"';

export class UpdateError extends Error {
  constructor(message, hint) { super(message); this.hint = hint; }
}

// Compara versões x.y.z: -1 se a<b, 0 se iguais, 1 se a>b. Inválida → null.
export function compareVersions(a, b) {
  const parse = (v) => {
    const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(v ?? '').trim());
    return m ? m.slice(1).map(Number) : null;
  };
  const pa = parse(a); const pb = parse(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

function checkUrl(url, what) {
  let u;
  try { u = new URL(url); } catch {
    throw new UpdateError(`Endereço de ${what} inválido: ${url}`,
      'use o padrão (sem GAVT_VERSION_URL/GAVT_TARBALL_URL) ou um endereço https válido.');
  }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1';
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:'))
    throw new UpdateError(`Endereço de ${what} recusado (só https): ${url}`,
      'baixe do endereço oficial: https://github.com/bielbal/gavt');
  return u;
}

async function fetchLimited(url, maxBytes, what, fetchImpl) {
  checkUrl(url, what);
  let res;
  try {
    res = await fetchImpl(url, { signal: AbortSignal.timeout(30000), redirect: 'follow' });
  } catch (e) {
    throw new UpdateError(`Não consegui baixar ${what} (${e.cause?.code ?? e.message}).`,
      'confira sua internet e rode `gavt update` de novo — nada foi alterado.');
  }
  // Redirect pra fora de https (exceto localhost de teste) não vale.
  if (res.url) checkUrl(res.url, what);
  if (!res.ok)
    throw new UpdateError(`Não consegui baixar ${what} (HTTP ${res.status}).`,
      'rode `gavt update` de novo em alguns minutos — nada foi alterado.');
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > maxBytes)
    throw new UpdateError(`Download de ${what} grande demais (${buf.length} bytes).`,
      'baixe do endereço oficial: https://github.com/bielbal/gavt — nada foi alterado.');
  return buf;
}

// Versão mais nova publicada no repo (package.json da main).
export async function fetchLatestVersion({ versionUrl, fetchImpl = fetch } = {}) {
  const buf = await fetchLimited(versionUrl, MAX_VERSION_BYTES, 'a versão nova', fetchImpl);
  let pkg;
  try { pkg = JSON.parse(buf.toString('utf8')); } catch {
    throw new UpdateError('A resposta do repo não é um package.json válido.',
      'rode `gavt update` de novo; se repetir, confira https://github.com/bielbal/gavt');
  }
  if (pkg.name !== 'gavt' || compareVersions(pkg.version, pkg.version) !== 0)
    throw new UpdateError('O package.json do repo não é do gavt (ou a versão é inválida).',
      'baixe do endereço oficial: https://github.com/bielbal/gavt — nada foi alterado.');
  return pkg.version;
}

async function extractTarball(buf, workDir) {
  const file = path.join(workDir, 'gavt.tar.gz');
  fs.writeFileSync(file, buf);
  let listing;
  try {
    ({ stdout: listing } = await execFileP('tar', ['-tzf', file], { timeout: 60000 }));
  } catch {
    throw new UpdateError('Download corrompido (não é um .tar.gz válido).',
      'rode `gavt update` de novo — provavelmente a conexão caiu no meio. Nada foi alterado.');
  }
  for (const entry of listing.split('\n').filter(Boolean)) {
    if (entry.startsWith('/') || entry.split('/').includes('..'))
      throw new UpdateError('Download suspeito (caminhos fora da pasta).',
        'baixe do endereço oficial: https://github.com/bielbal/gavt — nada foi alterado.');
  }
  // Symlink/hardlink dentro do pacote: recusado (poderia apontar pra fora).
  const { stdout: verbose } = await execFileP('tar', ['-tvzf', file], { timeout: 60000 });
  for (const line of verbose.split('\n').filter(Boolean)) {
    if (line[0] === 'l' || line[0] === 'h')
      throw new UpdateError('Download suspeito (link dentro do pacote).',
        'baixe do endereço oficial: https://github.com/bielbal/gavt — nada foi alterado.');
  }
  await execFileP('tar', ['--no-same-owner', '--no-same-permissions', '-xzf', file, '-C', workDir],
    { timeout: 60000 });
  const src = fs.readdirSync(workDir)
    .map((n) => path.join(workDir, n))
    .find((p) => fs.statSync(p).isDirectory() && fs.existsSync(path.join(p, 'package.json')));
  if (!src)
    throw new UpdateError('Download inválido (sem package.json).',
      'rode `gavt update` de novo; se repetir, baixe do GitHub: https://github.com/bielbal/gavt');
  return src;
}

function validateDest(dest, home) {
  if (!dest.endsWith(`${path.sep}gavt`) || dest === home || dest === path.parse(dest).root)
    throw new UpdateError(`Destino inválido: ${dest}`,
      'GAVT_HOME precisa terminar em /gavt (ex.: ~/.local/share/gavt).');
  try {
    if (fs.lstatSync(dest).isSymbolicLink())
      throw new UpdateError(`Destino é um link simbólico: ${dest}`,
        'remova o link ou aponte GAVT_HOME pra pasta de verdade.');
  } catch (e) { if (e instanceof UpdateError) throw e; /* não existe ainda: ok */ }
}

// Comando ~/.local/bin/gavt → instalação nova + linha de PATH (1 vez só).
// Arquivo comum no lugar do comando nunca é apagado: vira backup ao lado.
function ensureCommand(home, dest) {
  const binDir = path.join(home, '.local/bin');
  const target = path.join(binDir, 'gavt');
  fs.mkdirSync(binDir, { recursive: true });
  try {
    const st = fs.lstatSync(target);
    if (st.isSymbolicLink()) fs.unlinkSync(target);
    else fs.renameSync(target, `${target}.antes-do-gavt`);
  } catch { /* não existe ainda */ }
  fs.symlinkSync(path.join(dest, 'bin/gavt.js'), target);
  const rcName = fs.existsSync(path.join(home, '.zshrc')) ? '.zshrc' : '.bashrc';
  const rcPath = path.join(home, rcName);
  const text = fs.existsSync(rcPath) ? fs.readFileSync(rcPath, 'utf8') : '';
  if (!text.includes('.local/bin')) fs.appendFileSync(rcPath, `\n# gavt\n${PATH_LINE}\n`);
}

// Atualiza (ou só confere, com checkOnly). Retorna
// { oldVersion, newVersion, updated } — updated=false se já estava na nova.
export async function updateGavt({
  home = os.homedir(),
  dest = process.env.GAVT_HOME || installDir(home),
  versionUrl = process.env.GAVT_VERSION_URL || VERSION_URL,
  tarballUrl = process.env.GAVT_TARBALL_URL || TARBALL_URL,
  fetchImpl = fetch,
  checkOnly = false,
  onStep,
} = {}) {
  const oldVersion = currentVersion();
  validateDest(dest, home);
  onStep?.('Conferindo a versão mais nova');
  const newVersion = await fetchLatestVersion({ versionUrl, fetchImpl });
  const cmp = compareVersions(oldVersion, newVersion);
  if (cmp === null)
    throw new UpdateError(`Não reconheci a versão atual (${oldVersion}).`,
      'reinstale pelo instalador: curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh');
  if (cmp >= 0) return { oldVersion, newVersion, updated: false };
  if (checkOnly) return { oldVersion, newVersion, updated: false, available: true };

  onStep?.(`Baixando o gavt v${newVersion}`);
  const buf = await fetchLimited(tarballUrl, MAX_TARBALL_BYTES, 'o gavt novo', fetchImpl);

  const parent = path.dirname(dest);
  fs.mkdirSync(parent, { recursive: true });
  const work = fs.mkdtempSync(path.join(parent, '.gavt-update-'));
  let backup = null;
  try {
    const src = await extractTarball(buf, work);
    let pkg;
    try { pkg = JSON.parse(fs.readFileSync(path.join(src, 'package.json'), 'utf8')); } catch { pkg = null; }
    if (pkg?.name !== 'gavt' || pkg.version !== newVersion)
      throw new UpdateError('Os arquivos baixados não são o gavt da versão anunciada.',
        'baixe do endereço oficial: https://github.com/bielbal/gavt — nada foi alterado.');
    if (!fs.existsSync(path.join(src, 'bin/gavt.js')) || !fs.existsSync(path.join(src, 'src')))
      throw new UpdateError('Download incompleto (sem bin/ ou src/).',
        'rode `gavt update` de novo — nada foi alterado.');

    onStep?.(`Preparando o gavt v${newVersion}`);
    const stage = path.join(work, 'stage');
    fs.mkdirSync(stage);
    for (const name of GAVT_FILES) {
      if (name === 'node_modules') continue;
      const from = path.join(src, name);
      if (fs.existsSync(from)) fs.cpSync(from, path.join(stage, name), { recursive: true });
    }
    fs.chmodSync(path.join(stage, 'bin/gavt.js'), 0o755);

    onStep?.('Instalando dependências (Ink/React)');
    const npmArgs = fs.existsSync(path.join(stage, 'package-lock.json'))
      ? ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund']
      : ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'];
    try {
      await execFileP(process.platform === 'win32' ? 'npm.cmd' : 'npm', npmArgs,
        { cwd: stage, timeout: 300000 });
    } catch {
      // npm ci pode falhar com lockfile velho; tenta install antes de desistir.
      if (npmArgs[0] !== 'ci') throw new UpdateError('Não consegui instalar as dependências.',
        'confira sua internet e rode `gavt update` de novo — a versão antiga continua intacta.');
      try {
        await execFileP(process.platform === 'win32' ? 'npm.cmd' : 'npm',
          ['install', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'],
          { cwd: stage, timeout: 300000 });
      } catch {
        throw new UpdateError('Não consegui instalar as dependências.',
          'confira sua internet e rode `gavt update` de novo — a versão antiga continua intacta.');
      }
    }

    onStep?.('Trocando a versão antiga pela nova');
    // O que não é arquivo do gavt dentro da pasta antiga é preservado.
    if (fs.existsSync(dest)) {
      for (const entry of fs.readdirSync(dest)) {
        if (!GAVT_FILES.has(entry))
          fs.cpSync(path.join(dest, entry), path.join(stage, entry), { recursive: true });
      }
      backup = fs.mkdtempSync(path.join(parent, '.gavt-antigo-'));
      fs.rmdirSync(backup);
      fs.renameSync(dest, backup);
    }
    try {
      fs.renameSync(stage, dest);
    } catch (e) {
      if (backup && fs.existsSync(backup) && !fs.existsSync(dest)) fs.renameSync(backup, dest);
      backup = null;
      throw new UpdateError('Não consegui trocar a instalação.',
        `a versão antiga foi mantida; confira permissão em ${parent} e rode de novo.`);
    }
    if (backup) { fs.rmSync(backup, { recursive: true, force: true }); backup = null; }

    ensureCommand(home, dest);
    // Confere que a versão nova responde antes de dizer que deu certo.
    const { stdout } = await execFileP(process.execPath,
      [path.join(dest, 'bin/gavt.js'), '--version'], { timeout: 10000 });
    if (!stdout.trim().startsWith('gavt'))
      throw new UpdateError('A versão nova não respondeu ao --version.',
        'rode o instalador pra consertar: curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh');
    return { oldVersion, newVersion, updated: true };
  } finally {
    // Se a troca falhou no meio, devolve a instalação antiga.
    if (backup && fs.existsSync(backup) && !fs.existsSync(dest)) fs.renameSync(backup, dest);
    else if (backup) fs.rmSync(backup, { recursive: true, force: true });
    fs.rmSync(work, { recursive: true, force: true });
  }
}

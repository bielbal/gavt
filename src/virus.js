// gavt virus — buscador de vírus profundo, só reporta. NUNCA apaga nada.
//
// Duas camadas, ambas open source / sem rede:
// 1. ClamAV (antivírus open source) se estiver instalado: roda `clamscan`
//    (ou `clamdscan`) via execFile, sem shell, e lê os achados "FOUND".
// 2. Heurísticas próprias: executável disfarçado (magic bytes ≠ extensão),
//    dupla extensão, script em pasta de usuário, autostart suspeito e
//    arquivo oculto executável.
//
// O resultado é um relatório com severidade e motivo. Quem decide o que
// fazer com cada arquivo é o usuário — este módulo não tem código de exclusão.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { analyzeFile, analyzeFileAsync, isDeclarationFile, MODULE_DIRS, isModulePath } from './antivirus.js';

export { MODULE_DIRS, isModulePath };

const EXEC_EXT = new Set(['.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse',
  '.wsf', '.wsh', '.msi', '.dll', '.sh', '.bash', '.zsh', '.py', '.pl', '.rb', '.jar', '.apk',
  '.dmg', '.pkg', '.run', '.bin', '.elf', '.appimage', '.deb', '.rpm']);
const SCRIPT_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.pl', '.rb', '.js', '.vbs', '.ps1', '.bat', '.cmd']);
const DOC_EXT = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp', '.pdf', '.doc', '.docx',
  '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.mp3', '.mp4', '.zip', '.rar']);
const SENSITIVE = /(^|\/)(\.env(\..*)?|id_rsa.*|id_ed25519.*|.*\.pem|.*\.key|credentials.*)$/i;
// Pastas que a varredura padrão pula de vez: cache de pacotes da home e
// pastas sensíveis (milhares de arquivos, falso positivo em massa — caso
// real: 5.465 achados, quase tudo em ~/.bun/install/cache). Quem quiser
// olhar lá dentro aponta o caminho explicitamente: gavt virus <pasta>.
// Pastas de módulos do projeto (MODULE_DIRS: node_modules, vendor, .venv,
// target...) NÃO são puladas: entra-se só pra caçar executável disfarçado,
// sem acusar o código da dependência (ver inspectFile/analyzeFile).
const SKIP_DIRS = new Set(['.git', '.cache', '.ssh', '.gnupg', '.aws', '.kube',
  '.docker', '.mozilla', '.bun', '.npm', '.yarn', '.pnpm-store', '.cargo', '.rustup',
  '.gradle', '.m2', '.nuget', '.nvm', '.volta', '.asdf', '.pyenv', '.rbenv', '.deno',
  '.local/share/Trash', '.local/share/flatpak', '.local/share/pnpm', '.local/share/uv']);

// O caminho está dentro de cache de pacotes/dependência conhecido?
export function isPackageCachePath(p) {
  const parts = String(p).split(/[\\/]/);
  return parts.some((seg) => (SKIP_DIRS.has(seg) && seg !== '.git') || MODULE_DIRS.has(seg));
}

// Extensões normais dentro de pasta de módulos: código, texto, config e
// binário nativo legítimo (.node/.so/.dll de dependência, .pyc, .rlib...).
// Arquivo assim nem é aberto na varredura de módulos — rápido e sem acusar.
const MODULE_SAFE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.jsonc',
  '.md', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.lock', '.map', '.css', '.scss',
  '.html', '.xml', '.svg', '.py', '.pyc', '.pyi', '.rb', '.php', '.go', '.rs', '.java', '.class',
  '.c', '.h', '.cpp', '.hpp', '.cs', '.fs', '.ex', '.exs', '.erl', '.hs', '.swift', '.kt',
  '.node', '.so', '.dylib', '.dll', '.a', '.o', '.obj', '.rlib', '.rmeta', '.wasm', '.d',
  '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.exe', '.bin', '.elf', '.jar', '.nupkg',
  '.whl', '.egg-info', '.dist-info', '.typed', '.flow', '.snap', '.proto', '.sql', '.csv']);

// Magic bytes dos formatos executáveis mais comuns.
export function magicKind(buf) {
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return 'ELF (Linux)';
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'PE (Windows .exe/.dll)';
  if (buf.length >= 4) {
    const m = buf.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(m)) return 'Mach-O (macOS)';
  }
  if (buf.length >= 2 && buf[0] === 0x23 && buf[1] === 0x21) return 'script (shebang #!)';
  return null;
}

function head(p, n = 512) {
  const fd = fs.openSync(p, 'r');
  try {
    const buf = Buffer.alloc(n);
    const read = fs.readSync(fd, buf, 0, n, 0);
    return buf.subarray(0, read);
  } finally { fs.closeSync(fd); }
}

function lstatSafe(p) { try { return fs.lstatSync(p); } catch { return null; } }

// Heurísticas num arquivo. Retorna achados [{path, severity, reason, source:'heuristica'}].
export function inspectFile(p, st, { inModule = isModulePath(p) } = {}) {
  const findings = [];
  const name = path.basename(p);
  const lower = name.toLowerCase();
  const ext = path.extname(lower);
  const add = (severity, reason, rule) => findings.push({ path: p, severity, reason, source: 'heuristica', rule });

  // dupla extensão: foto.jpg.exe / documento.pdf.scr
  const parts = lower.split('.');
  if (parts.length >= 3 && DOC_EXT.has('.' + parts[parts.length - 2]) && EXEC_EXT.has(ext)) {
    add('alta', `dupla extensão (${parts.slice(-2).join('.')}) — clássico disfarce de vírus`, 'dupla-extensao');
  }

  // Dentro de módulo, código/texto/binário nativo legítimo nem é aberto:
  // só nome suspeito (dupla extensão, acima) ou extensão de documento/
  // desconhecida merece olhar os magic bytes.
  if (inModule && MODULE_SAFE_EXT.has(ext) && !findings.length) return findings;

  let magic = null;
  try { magic = magicKind(head(p)); } catch { /* sem leitura: só nome */ }
  if (magic && DOC_EXT.has(ext)) {
    add('alta', `executável disfarçado: conteúdo é ${magic}, mas o nome finge ser ${ext}`, 'disfarce');
  } else if (magic && !EXEC_EXT.has(ext) && ext !== '' && !isDeclarationFile(p)
      && !(inModule && MODULE_SAFE_EXT.has(ext))) {
    add('media', `conteúdo executável (${magic}) com extensão incomum (${ext})`, 'disfarce');
  }

  // Daqui pra baixo é regra de pasta de usuário: dentro de módulo, oculto
  // executável (.bin), script e binário sem extensão (target/, .venv/bin)
  // são o normal da dependência — não acusar.
  if (inModule) return findings;

  const executable = (st.mode & 0o111) !== 0;
  if (name.startsWith('.') && name.length > 1 && (executable || magic)) {
    add('media', 'arquivo oculto executável', 'oculto-executavel');
  }
  const inUserDrop = /(^|\/)(Downloads|Desktop|Área de Trabalho|tmp)(\/|$)/.test(p);
  if (inUserDrop && SCRIPT_EXT.has(ext)) {
    add('media', `script (${ext}) em pasta de usuário — confira a origem antes de rodar`, 'script-pasta-usuario');
  }
  if (inUserDrop && executable && !ext && magic) {
    add('media', `executável sem extensão em pasta de usuário (${magic})`, 'executavel-sem-extensao');
  }
  return findings;
}

// Autostart suspeito: .desktop / systemd user apontando pra oculto, /tmp ou Downloads.
export function inspectAutostart(home) {
  const findings = [];
  const dirs = [
    path.join(home, '.config/autostart'),
    path.join(home, '.config/systemd/user'),
  ];
  for (const dir of dirs) {
    let names = [];
    try { names = fs.readdirSync(dir); } catch { continue; }
    for (const name of names) {
      const p = path.join(dir, name);
      const st = lstatSafe(p);
      if (!st?.isFile() || st.isSymbolicLink()) continue;
      let text = '';
      try { text = fs.readFileSync(p, 'utf8').slice(0, 65536); } catch { continue; }
      const execLine = text.split('\n').find((l) => /^(Exec|ExecStart)\s*=/.test(l)) ?? '';
      const target = execLine.replace(/^(Exec|ExecStart)\s*=\s*-?/, '').trim().split(/\s+/)[0] ?? '';
      if (!target) continue;
      const suspicious = target.startsWith('/tmp/') || target.includes('/Downloads/')
        || /\/\.[^/]+$/.test(target) || target.includes('/.cache/');
      if (suspicious) {
        findings.push({
          path: p, severity: 'alta', source: 'heuristica', rule: 'autostart-suspeito',
          reason: `autostart suspeito: inicia "${target}" ao logar`,
        });
      }
    }
  }
  return findings;
}

// Acha um binário no PATH sem shell.
export function findInPath(name, env = process.env) {
  for (const dir of (env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, name);
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch { /* segue */ }
  }
  return null;
}

// Roda o ClamAV (open source) se instalado. Runner injetável pra teste.
// Retorna { available, findings, error } — nunca apaga (sem --remove).
export function runClamAV(targets, { runner = execFile, env = process.env, timeoutMs = 600000 } = {}) {
  const bin = findInPath('clamscan', env) ?? findInPath('clamdscan', env);
  if (!bin) return Promise.resolve({ available: false, findings: [], error: null });
  const args = ['--infected', '--no-summary', '--recursive=yes',
    '--exclude-dir=(^|/)(node_modules|vendor|\.venv|venv|target|Pods|bower_components|\.terraform|__pycache__|\.bun|\.npm|\.cache|\.cargo|\.yarn)(/|$)', '--', ...targets];
  return new Promise((resolve) => {
    runner(bin, args, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => {
      // clamscan: 0 = limpo, 1 = achou vírus, 2 = erro.
      const findings = [];
      for (const line of String(stdout ?? '').split('\n')) {
        const m = line.match(/^(.*): (.+) FOUND$/);
        if (m) findings.push({ path: m[1], severity: 'alta', source: 'clamav', rule: 'clamav', reason: `ClamAV detectou: ${m[2]}` });
      }
      const error = err && err.code !== 1 && !findings.length
        ? `ClamAV falhou (${err.code ?? err.message})` : null;
      resolve({ available: true, bin, findings, error });
    });
  });
}

// Assinaturas do ClamAV precisam atualizar (freshclam). Avisa se velhas/ausentes.
export function clamavStatus({ env = process.env, dbDirs = null, now = Date.now() } = {}) {
  const bin = findInPath('clamscan', env) ?? findInPath('clamdscan', env);
  const freshclam = findInPath('freshclam', env);
  if (!bin) return { available: false, freshclam: Boolean(freshclam), dbAgeDays: null,
    warning: 'ClamAV não instalado — só heurísticas + análise de código. 💡 sudo apt install clamav' };
  const dirs = dbDirs ?? ['/var/lib/clamav', '/usr/local/var/lib/clamav',
    path.join(os.homedir(), '.clamav')];
  let newest = null;
  for (const dir of dirs) {
    let names = [];
    try { names = fs.readdirSync(dir); } catch { continue; }
    for (const name of names) {
      if (!/^(main|daily|bytecode)\.(cvd|cld)$/.test(name)) continue;
      try { const m = fs.statSync(path.join(dir, name)).mtimeMs; if (!newest || m > newest) newest = m; } catch {}
    }
  }
  const dbAgeDays = newest ? Math.floor((now - newest) / 86400000) : null;
  const warning = dbAgeDays === null
    ? 'Assinaturas do ClamAV não encontradas — atualize: sudo freshclam'
    : dbAgeDays > 7
      ? `Assinaturas do ClamAV com ${dbAgeDays} dias — atualize: sudo freshclam`
      : null;
  return { available: true, freshclam: Boolean(freshclam), dbAgeDays, warning };
}

// Resumo agrupado: milhares de achados viram poucas linhas legíveis
// (por regra, com contagem, arquivos afetados e exemplos).
export function summarizeFindings(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = f.rule ?? f.source ?? 'outro';
    let g = groups.get(key);
    if (!g) {
      g = { rule: key, source: f.source, severity: f.severity, count: 0,
        files: new Set(), examples: [],
        label: String(f.reason).replace(/^linha \d+: /, '').split(':')[0].split(' — ')[0] };
      groups.set(key, g);
    }
    g.count++;
    g.files.add(f.path);
    const order = { alta: 0, media: 1, baixa: 2 };
    if (order[f.severity] < order[g.severity]) g.severity = f.severity;
    if (g.examples.length < 3 && !g.examples.includes(f.path)) g.examples.push(f.path);
  }
  const order = { alta: 0, media: 1, baixa: 2 };
  return [...groups.values()]
    .map((g) => ({ ...g, files: g.files.size }))
    .sort((a, b) => order[a.severity] - order[b.severity] || b.count - a.count);
}

// Cache de análise: arquivo que não mudou (tamanho+mtime) não é relido;
// conteúdo idêntico (hash sha256) em outro caminho reaproveita o resultado.
// Persistido em ~/.cache/gavt/antivirus-cache.json — apagar o cache é seguro.
function loadCache(cacheFile) {
  if (!cacheFile) return { byPath: {}, byHash: {} };
  try {
    const data = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    if (data && typeof data === 'object') return { byPath: data.byPath ?? {}, byHash: data.byHash ?? {} };
  } catch { /* cache ausente/corrompido: começa vazio */ }
  return { byPath: {}, byHash: {} };
}
function saveCache(cacheFile, cache) {
  if (!cacheFile) return;
  try {
    fs.mkdirSync(path.dirname(cacheFile), { recursive: true });
    fs.writeFileSync(cacheFile, JSON.stringify(cache));
  } catch { /* cache é otimização: falhar aqui não quebra a varredura */ }
}
function cacheLookup(cache, p, st) {
  const hit = cache.byPath[p];
  if (hit && hit.size === st.size && hit.mtimeMs === st.mtimeMs) return hit.result;
  return null;
}
function cacheStore(cache, p, st, av) {
  if (!av) return;
  const result = { score: av.score, lines: av.lines, hash: av.hash ?? null,
    findings: av.findings.map(({ path: _p, ...rest }) => rest) };
  cache.byPath[p] = { size: st.size, mtimeMs: st.mtimeMs, result };
  if (av.hash) cache.byHash[av.hash] = result;
}
function findingsFromAv(p, av) {
  return av.findings.map((f) => ({
    ...f, path: p,
    reason: `${f.line ? `linha ${f.line}: ` : ''}${f.reason}${f.excerpt ? ` — ${f.excerpt}` : ''} [score do arquivo: ${av.score}/100]`,
  }));
}

// Raízes padrão enxutas: pastas onde arquivo de fora cai (Downloads, Desktop,
// Documentos, Imagens) + só o TOPO da home (oculto executável). Não varre a
// home inteira recursivamente — era assim que chegava a 100 mil arquivos de
// cache de pacotes. Pasta específica: gavt virus <caminho> varre recursivo.
function startRootsFor(home, roots, maxDepth) {
  if (roots) return roots.map((dir) => ({ dir, maxDepth }));
  return [
    ...['Downloads', 'Desktop', 'Área de Trabalho', 'Documents', 'Documentos', 'Pictures', 'Imagens']
      .map((d) => ({ dir: path.join(home, d), maxDepth })),
    { dir: home, maxDepth: 0 },
  ];
}

function collectSync({ home, roots, maxFiles, maxDepth }) {
  const files = [];
  const seenDirs = new Set();
  let skipped = 0;
  const walk = (dir, depth, limit, inModule) => {
    if (depth > limit || files.length >= maxFiles) return;
    const real = path.resolve(dir);
    if (seenDirs.has(real)) return;
    seenDirs.add(real);
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (files.length >= maxFiles) return;
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) { skipped++; continue; }
      if (e.isDirectory()) {
        if (depth >= limit) { skipped++; continue; }
        const rel = path.relative(home, p);
        if (SKIP_DIRS.has(e.name) || SKIP_DIRS.has(rel)) { skipped++; continue; }
        walk(p, depth + 1, limit, inModule || MODULE_DIRS.has(e.name));
      } else if (e.isFile()) {
        if (SENSITIVE.test(p)) { skipped++; continue; }
        const st = lstatSafe(p);
        if (st) files.push({ p, st, inModule });
      }
    }
  };
  for (const { dir, maxDepth: limit } of startRootsFor(home, roots, maxDepth)) {
    const st = lstatSafe(dir);
    if (st?.isDirectory() && !st.isSymbolicLink()) walk(dir, 0, limit, isModulePath(dir));
  }
  return { files, skipped };
}

async function collectAsync({ home, roots, maxFiles, maxDepth }) {
  const files = [];
  const seenDirs = new Set();
  let skipped = 0;
  const queue = startRootsFor(home, roots, maxDepth)
    .filter(({ dir }) => { const st = lstatSafe(dir); return st?.isDirectory() && !st.isSymbolicLink(); })
    .map(({ dir, maxDepth: limit }) => ({ dir, depth: 0, limit, inModule: isModulePath(dir) }));
  while (queue.length && files.length < maxFiles) {
    const batch = queue.splice(0, 32); // pastas em paralelo
    const results = await Promise.all(batch.map(async ({ dir, depth, limit, inModule }) => {
      const real = path.resolve(dir);
      if (seenDirs.has(real)) return [];
      seenDirs.add(real);
      try { return (await fs.promises.readdir(dir, { withFileTypes: true })).map((e) => ({ e, dir, depth, limit, inModule })); }
      catch { return []; }
    }));
    for (const { e, dir, depth, limit, inModule } of results.flat()) {
      if (files.length >= maxFiles) break;
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) { skipped++; continue; }
      if (e.isDirectory()) {
        if (depth >= limit) { skipped++; continue; }
        const rel = path.relative(home, p);
        if (SKIP_DIRS.has(e.name) || SKIP_DIRS.has(rel)) { skipped++; continue; }
        queue.push({ dir: p, depth: depth + 1, limit, inModule: inModule || MODULE_DIRS.has(e.name) });
      } else if (e.isFile()) {
        if (SENSITIVE.test(p)) { skipped++; continue; }
        const st = lstatSafe(p);
        if (st) files.push({ p, st, inModule });
      }
    }
  }
  return { files, skipped };
}

function finishScan(findings, scanned, skipped, scannedLines, cachedFiles) {
  const uniq = [...new Map(findings.map((f) => [`${f.path}|${f.reason}`, f])).values()];
  const order = { alta: 0, media: 1, baixa: 2 };
  uniq.sort((a, b) => order[a.severity] - order[b.severity]
    || (b.points ?? 0) - (a.points ?? 0) || a.path.localeCompare(b.path));
  return { findings: uniq, summary: summarizeFindings(uniq), scanned, skipped, scannedLines, cachedFiles };
}

// Varredura das pastas do usuário. Só lê; symlink nunca é seguido; segredos
// (.env, chaves) nem são abertos; cache de pacotes pulado; pasta de
// módulos só é olhada em busca de executável disfarçado.
export function scanHeuristics({ home = os.homedir(), roots = null, maxFiles = 100000, maxDepth = 8, cacheFile = null } = {}) {
  const findings = [...inspectAutostart(home)];
  const { files, skipped } = collectSync({ home, roots, maxFiles, maxDepth });
  const cache = loadCache(cacheFile);
  let scannedLines = 0, cachedFiles = 0;
  for (const { p, st, inModule } of files) {
    findings.push(...inspectFile(p, st, { inModule }));
    if (inModule) continue; // dependência: sem análise linha a linha
    const hit = cacheLookup(cache, p, st);
    if (hit) { cachedFiles++; scannedLines += hit.lines; findings.push(...findingsFromAv(p, hit)); continue; }
    const av = analyzeFile(p, st);
    if (av) { scannedLines += av.lines; cacheStore(cache, p, st, av); findings.push(...findingsFromAv(p, av)); }
  }
  saveCache(cacheFile, cache);
  return finishScan(findings, files.length, skipped, scannedLines, cachedFiles);
}

// Mesma varredura, com leitura/análise em paralelo (pool). É o caminho do CLI.
export async function scanHeuristicsAsync({ home = os.homedir(), roots = null, maxFiles = 100000,
  maxDepth = 8, cacheFile = null, concurrency = 16 } = {}) {
  const findings = [...inspectAutostart(home)];
  const { files, skipped } = await collectAsync({ home, roots, maxFiles, maxDepth });
  const cache = loadCache(cacheFile);
  let scannedLines = 0, cachedFiles = 0, idx = 0;
  const worker = async () => {
    while (idx < files.length) {
      const { p, st, inModule } = files[idx++];
      findings.push(...inspectFile(p, st, { inModule }));
      if (inModule) continue; // dependência: sem análise linha a linha
      const hit = cacheLookup(cache, p, st);
      if (hit) { cachedFiles++; scannedLines += hit.lines; findings.push(...findingsFromAv(p, hit)); continue; }
      const av = await analyzeFileAsync(p, st);
      if (av) { scannedLines += av.lines; cacheStore(cache, p, st, av); findings.push(...findingsFromAv(p, av)); }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, files.length)) }, worker));
  saveCache(cacheFile, cache);
  return finishScan(findings, files.length, skipped, scannedLines, cachedFiles);
}

// Relatório completo: heurísticas + ClamAV. Nada é apagado, nunca.
export async function scanVirus({ home = os.homedir(), roots = null, clamav = true, runner, env, cache = true } = {}) {
  const cacheFile = cache ? path.join(home, '.cache', 'gavt', 'antivirus-cache.json') : null;
  const heur = await scanHeuristicsAsync({ home, roots, cacheFile });
  const targets = roots ?? [home];
  const clam = clamav
    ? await runClamAV(targets, { runner, env })
    : { available: false, findings: [], error: null };
  const findings = [...clam.findings, ...heur.findings];
  const status = clamavStatus({ env });
  return {
    findings,
    summary: summarizeFindings(findings),
    scanned: heur.scanned,
    scannedLines: heur.scannedLines ?? 0,
    skipped: heur.skipped,
    cachedFiles: heur.cachedFiles ?? 0,
    clamav: { available: clam.available, error: clam.error ?? null,
      freshclam: status.freshclam, dbAgeDays: status.dbAgeDays, warning: status.warning },
    clean: findings.length === 0,
  };
}

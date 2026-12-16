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
import { analyzeFile } from './antivirus.js';

const EXEC_EXT = new Set(['.exe', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse',
  '.wsf', '.wsh', '.msi', '.dll', '.sh', '.bash', '.zsh', '.py', '.pl', '.rb', '.jar', '.apk',
  '.dmg', '.pkg', '.run', '.bin', '.elf', '.appimage', '.deb', '.rpm']);
const SCRIPT_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.pl', '.rb', '.js', '.vbs', '.ps1', '.bat', '.cmd']);
const DOC_EXT = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp', '.pdf', '.doc', '.docx',
  '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.mp3', '.mp4', '.zip', '.rar']);
const SENSITIVE = /(^|\/)(\.env(\..*)?|id_rsa.*|id_ed25519.*|.*\.pem|.*\.key|credentials.*)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.cache', '.ssh', '.gnupg', '.aws', '.kube', '.docker', '.mozilla', '.local/share/Trash']);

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
export function inspectFile(p, st) {
  const findings = [];
  const name = path.basename(p);
  const lower = name.toLowerCase();
  const ext = path.extname(lower);
  const add = (severity, reason) => findings.push({ path: p, severity, reason, source: 'heuristica' });

  // dupla extensão: foto.jpg.exe / documento.pdf.scr
  const parts = lower.split('.');
  if (parts.length >= 3 && DOC_EXT.has('.' + parts[parts.length - 2]) && EXEC_EXT.has(ext)) {
    add('alta', `dupla extensão (${parts.slice(-2).join('.')}) — clássico disfarce de vírus`);
  }

  let magic = null;
  try { magic = magicKind(head(p)); } catch { /* sem leitura: só nome */ }
  if (magic && DOC_EXT.has(ext)) {
    add('alta', `executável disfarçado: conteúdo é ${magic}, mas o nome finge ser ${ext}`);
  } else if (magic && !EXEC_EXT.has(ext) && ext !== '') {
    add('media', `conteúdo executável (${magic}) com extensão incomum (${ext})`);
  }

  const executable = (st.mode & 0o111) !== 0;
  if (name.startsWith('.') && name.length > 1 && (executable || magic)) {
    add('media', 'arquivo oculto executável');
  }
  const inUserDrop = /(^|\/)(Downloads|Desktop|Área de Trabalho|tmp)(\/|$)/.test(p);
  if (inUserDrop && SCRIPT_EXT.has(ext)) {
    add('media', `script (${ext}) em pasta de usuário — confira a origem antes de rodar`);
  }
  if (inUserDrop && executable && !ext && magic) {
    add('media', `executável sem extensão em pasta de usuário (${magic})`);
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
          path: p, severity: 'alta', source: 'heuristica',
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
  const args = ['--infected', '--no-summary', '--recursive=yes', '--', ...targets];
  return new Promise((resolve) => {
    runner(bin, args, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => {
      // clamscan: 0 = limpo, 1 = achou vírus, 2 = erro.
      const findings = [];
      for (const line of String(stdout ?? '').split('\n')) {
        const m = line.match(/^(.*): (.+) FOUND$/);
        if (m) findings.push({ path: m[1], severity: 'alta', source: 'clamav', reason: `ClamAV detectou: ${m[2]}` });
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

// Varredura profunda das pastas do usuário. Só lê; symlink nunca é seguido;
// segredos (.env, chaves) nem são abertos. Limites pra não travar a máquina.
export function scanHeuristics({ home = os.homedir(), roots = null, maxFiles = 100000, maxDepth = 8 } = {}) {
  const startRoots = roots ?? [
    path.join(home, 'Downloads'), path.join(home, 'Desktop'),
    path.join(home, 'Área de Trabalho'), path.join(home, 'Documents'),
    path.join(home, 'Documentos'), path.join(home, 'Pictures'), path.join(home, 'Imagens'),
    home, // ocultos executáveis no topo da home
  ];
  const findings = [...inspectAutostart(home)];
  const seenDirs = new Set();
  let scanned = 0, skipped = 0, scannedLines = 0;

  const walk = (dir, depth) => {
    if (depth > maxDepth || scanned >= maxFiles) return;
    const real = path.resolve(dir);
    if (seenDirs.has(real)) return;
    seenDirs.add(real);
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (scanned >= maxFiles) return;
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) { skipped++; continue; }
      if (e.isDirectory()) {
        const rel = path.relative(home, p);
        if (SKIP_DIRS.has(e.name) || SKIP_DIRS.has(rel)) { skipped++; continue; }
        if (dir === home && depth === 0 && !e.name.startsWith('.')
          && startRoots.some((r) => path.resolve(r) === p)) continue; // já é raiz própria
        walk(p, depth + 1);
      } else if (e.isFile()) {
        if (SENSITIVE.test(p)) { skipped++; continue; }
        const st = lstatSafe(p);
        if (!st) continue;
        scanned++;
        findings.push(...inspectFile(p, st));
        const av = analyzeFile(p, st);
        if (av) {
          scannedLines += av.lines;
          for (const f of av.findings) findings.push({
            ...f,
            reason: `${f.line ? `linha ${f.line}: ` : ''}${f.reason}${f.excerpt ? ` — ${f.excerpt}` : ''} [score do arquivo: ${av.score}/100]`,
          });
        }
      }
    }
  };
  for (const r of startRoots) {
    const st = lstatSafe(r);
    if (st?.isDirectory() && !st.isSymbolicLink()) walk(r, r === home ? 0 : 0);
  }
  // dedupe por caminho+motivo
  const uniq = [...new Map(findings.map((f) => [`${f.path}|${f.reason}`, f])).values()];
  const order = { alta: 0, media: 1, baixa: 2 };
  uniq.sort((a, b) => order[a.severity] - order[b.severity] || a.path.localeCompare(b.path));
  return { findings: uniq, scanned, skipped, scannedLines };
}

// Relatório completo: heurísticas + ClamAV. Nada é apagado, nunca.
export async function scanVirus({ home = os.homedir(), roots = null, clamav = true, runner, env } = {}) {
  const heur = scanHeuristics({ home, roots });
  const targets = roots ?? [home];
  const clam = clamav
    ? await runClamAV(targets, { runner, env })
    : { available: false, findings: [], error: null };
  const findings = [...clam.findings, ...heur.findings];
  const status = clamavStatus({ env });
  return {
    findings,
    scanned: heur.scanned,
    scannedLines: heur.scannedLines ?? 0,
    skipped: heur.skipped,
    clamav: { available: clam.available, error: clam.error ?? null,
      freshclam: status.freshclam, dbAgeDays: status.dbAgeDays, warning: status.warning },
    clean: findings.length === 0,
  };
}

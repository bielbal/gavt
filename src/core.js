// gavt core — varredura e limpeza seguras.
// Regra de ouro: nada é apagado sem estar no plano (dry-run) e sem OK explícito.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

export const CATEGORIES = [
  { id: 'cache', nome: 'Cache', descricao: 'Cache de apps e navegadores (~/.cache)' },
  { id: 'temp', nome: 'Temporários', descricao: 'Arquivos temporários antigos seus' },
  { id: 'trash', nome: 'Lixeira', descricao: 'O que já está na lixeira' },
  { id: 'logs', nome: 'Logs', descricao: 'Logs antigos de apps' },
  { id: 'downloads', nome: 'Downloads antigos', descricao: 'Arquivos parados em Downloads há +30 dias' },
  { id: 'images', nome: 'Imagens grandes/duplicadas', descricao: 'Imagens +5 MB e cópias idênticas (mantém 1)' },
  { id: 'node_modules', nome: 'node_modules esquecidos', descricao: 'Dependências paradas há +30 dias (npm install recria)' },
];

const DAY = 86400000;
export const now = () => Date.now();

// Pastas que NUNCA são apagadas (nem dentro delas, salvo categorias explícitas de arquivo).
export function protectedRoots(home = os.homedir()) {
  return [
    '/', '/etc', '/usr', '/bin', '/sbin', '/boot', '/sys', '/proc', '/dev',
    '/System', '/Library', '/Applications', 'C:\\Windows', 'C:\\Program Files',
    home,
    path.join(home, 'Documents'), path.join(home, 'Documentos'),
    path.join(home, 'Desktop'), path.join(home, 'Área de Trabalho'),
    path.join(home, '.ssh'), path.join(home, '.gnupg'), path.join(home, '.config'),
    path.join(home, '.aws'), path.join(home, '.kube'), path.join(home, '.docker'),
  ];
}

const SENSITIVE_NAME = /(^|\/)(\.env(\..*)?|id_rsa.*|id_ed25519.*|.*\.pem|.*\.key|credentials.*|.*secret.*)$/i;

function isUnder(p, root) {
  const rel = path.relative(root, p);
  return rel === '' || (!rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
}

// Um caminho é protegido se é raiz protegida, está dentro de pasta sensível,
// ou é arquivo sensível. Categorias de arquivo (downloads/images) podem
// liberar arquivos específicos via `allowFileRoots`.
export function isProtected(p, { home = os.homedir(), allowFileRoots = [] } = {}) {
  const abs = path.resolve(p);
  if (SENSITIVE_NAME.test(abs)) return true;
  for (const root of protectedRoots(home)) {
    if (abs === root) return true;
    // sistema e pastas sensíveis: tudo dentro é protegido
    const hard = (root !== '/' && !root.startsWith(home)) || ['.ssh', '.gnupg', '.config', '.aws', '.kube', '.docker']
      .some((d) => root === path.join(home, d));
    if (hard && isUnder(abs, root)) return true;
    // Documents/Desktop: protegido, exceto se categoria liberou arquivo ali
    if (isUnder(abs, root) && root !== home && root !== '/' && root.startsWith(home)) {
      if (!allowFileRoots.some((r) => isUnder(abs, r) && abs !== r)) return true;
    }
  }
  return false;
}

export function formatBytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${units[i]}`;
}

function lstatSafe(p) { try { return fs.lstatSync(p); } catch { return null; } }

// Tamanho de arquivo/pasta sem seguir symlinks. Limite de entradas p/ não travar.
export function sizeOf(p, limit = 200000) {
  const st = lstatSafe(p);
  if (!st || st.isSymbolicLink()) return 0;
  if (st.isFile()) return st.size;
  if (!st.isDirectory()) return 0;
  let total = 0, seen = 0;
  const stack = [p];
  while (stack.length && seen < limit) {
    const dir = stack.pop();
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (++seen > limit) break;
      const full = path.join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) stack.push(full);
      else if (e.isFile()) { const s = lstatSafe(full); if (s) total += s.size; }
    }
  }
  return total;
}

function children(dir) {
  try { return fs.readdirSync(dir).map((n) => path.join(dir, n)); } catch { return []; }
}

function item(category, p, reason, home, allowFileRoots = []) {
  const st = lstatSafe(p);
  if (!st || st.isSymbolicLink()) return null; // symlink: nunca mexe
  if (isProtected(p, { home, allowFileRoots })) return null;
  const size = sizeOf(p);
  if (size === 0 && st.isFile()) return null;
  return { category, path: p, size, reason, mtime: st.mtimeMs };
}

function rootsFor(category, home, platform) {
  switch (category) {
    case 'cache': return platform === 'darwin'
      ? [path.join(home, 'Library/Caches')]
      : [path.join(home, '.cache')];
    case 'trash': return platform === 'darwin'
      ? [path.join(home, '.Trash')]
      : [path.join(home, '.local/share/Trash/files'), path.join(home, '.local/share/Trash/info')];
    case 'logs': return platform === 'darwin'
      ? [path.join(home, 'Library/Logs')]
      : [path.join(home, '.local/state'), path.join(home, '.npm/_logs')];
    case 'downloads': return [path.join(home, 'Downloads')];
    case 'images': return [path.join(home, 'Pictures'), path.join(home, 'Imagens'), path.join(home, 'Downloads')];
    default: return [];
  }
}

const IMAGE_EXT = new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.tiff', '.heic', '.avif']);

function hashFile(p) {
  const h = crypto.createHash('sha256');
  h.update(fs.readFileSync(p));
  return h.digest('hex');
}

// Varre e monta o plano. NÃO apaga nada (dry-run por construção).
export function scan({ home = os.homedir(), platform = process.platform, categories = null,
  maxAgeDays = 30, tmpDir = os.tmpdir(), devRoots = null, nowMs = now() } = {}) {
  const wanted = categories ?? CATEGORIES.map((c) => c.id);
  const items = [];
  const add = (it) => { if (it) items.push(it); };

  for (const cat of wanted) {
    if (cat === 'temp') {
      for (const p of children(tmpDir)) {
        const st = lstatSafe(p);
        if (!st || st.isSymbolicLink()) continue;
        if (typeof process.getuid === 'function' && st.uid !== process.getuid()) continue; // só os seus
        if (nowMs - st.mtimeMs < DAY) continue; // só +1 dia
        // temp fica fora do home: libera explicitamente a raiz tmp
        if (isProtected(p, { home }) && !isUnder(path.resolve(p), path.resolve(tmpDir))) continue;
        if (SENSITIVE_NAME.test(p)) continue;
        add({ category: cat, path: p, size: sizeOf(p), reason: 'temporário com +1 dia', mtime: st.mtimeMs });
      }
      continue;
    }
    if (cat === 'node_modules') {
      const roots = devRoots ?? [home, path.join(home, 'workspace'), path.join(home, 'projects'),
        path.join(home, 'dev'), path.join(home, 'code')];
      const found = new Set();
      const walk = (dir, depth) => {
        if (depth > 4) return;
        for (const p of children(dir)) {
          const st = lstatSafe(p);
          if (!st?.isDirectory() || st.isSymbolicLink()) continue;
          const name = path.basename(p);
          if (name === 'node_modules') {
            if (nowMs - st.mtimeMs >= maxAgeDays * DAY && !found.has(p)) {
              found.add(p);
              add(item(cat, p, `parado há +${maxAgeDays} dias`, home));
            }
            continue; // não desce dentro
          }
          if (name.startsWith('.') || isProtected(p, { home })) continue;
          walk(p, depth + 1);
        }
      };
      for (const r of roots) if (fs.existsSync(r)) walk(r, r === home ? 2 : 0);
      continue;
    }
    if (cat === 'images') {
      const files = [];
      for (const root of rootsFor(cat, home, platform)) {
        for (const p of children(root)) {
          const st = lstatSafe(p);
          if (!st?.isFile() || st.isSymbolicLink()) continue;
          if (!IMAGE_EXT.has(path.extname(p).toLowerCase())) continue;
          files.push({ p, size: st.size, root });
        }
      }
      // duplicadas: mesmo tamanho + mesmo hash; mantém a primeira
      const bySize = new Map();
      for (const f of files) bySize.set(f.size, [...(bySize.get(f.size) ?? []), f]);
      const dupPaths = new Set();
      for (const group of bySize.values()) {
        if (group.length < 2) continue;
        const byHash = new Map();
        for (const f of group) {
          try { const h = hashFile(f.p); byHash.set(h, [...(byHash.get(h) ?? []), f]); } catch {}
        }
        for (const same of byHash.values()) {
          for (const f of same.slice(1)) {
            dupPaths.add(f.p);
            add(item(cat, f.p, 'duplicada idêntica (1 cópia fica)', home, [f.root]));
          }
        }
      }
      for (const f of files) {
        if (f.size >= 5 * 1024 * 1024 && !dupPaths.has(f.p)) {
          add(item(cat, f.p, 'imagem grande (+5 MB)', home, [f.root]));
        }
      }
      continue;
    }
    // cache / trash / logs / downloads: filhos diretos das raízes da categoria
    for (const root of rootsFor(cat, home, platform)) {
      for (const p of children(root)) {
        const st = lstatSafe(p);
        if (!st || st.isSymbolicLink()) continue;
        if (cat === 'downloads') {
          if (!st.isFile()) continue; // pasta em Downloads: não mexe
          if (nowMs - st.mtimeMs < maxAgeDays * DAY) continue;
          add(item(cat, p, `parado há +${maxAgeDays} dias`, home, [root]));
        } else if (cat === 'logs') {
          const isLog = st.isFile() && /\.log(\.\d+)?$/.test(p);
          if (root.endsWith('_logs') || isLog) {
            if (nowMs - st.mtimeMs >= 7 * DAY) add(item(cat, p, 'log com +7 dias', home));
          }
        } else {
          add(item(cat, p, cat === 'trash' ? 'já está na lixeira' : 'cache de app', home));
        }
      }
    }
  }

  const byCategory = {};
  for (const c of CATEGORIES) {
    const list = items.filter((i) => i.category === c.id);
    byCategory[c.id] = { ...c, items: list, total: list.reduce((a, i) => a + i.size, 0) };
  }
  return { items, byCategory, total: items.reduce((a, i) => a + i.size, 0), scannedAt: nowMs };
}

// Apaga SOMENTE itens do plano, revalidando cada um na hora.
// Sem `confirm: true` não apaga nada — é o OK explícito.
export function execute(plan, { confirm = false, home = os.homedir(), categories = null, tmpDir = os.tmpdir() } = {}) {
  if (!confirm) return { deleted: [], skipped: plan.items.map((i) => ({ ...i, why: 'sem confirmação (dry-run)' })), freed: 0 };
  const deleted = [], skipped = [];
  let freed = 0;
  for (const it of plan.items) {
    if (categories && !categories.includes(it.category)) { skipped.push({ ...it, why: 'categoria não confirmada' }); continue; }
    const st = lstatSafe(it.path);
    if (!st) { skipped.push({ ...it, why: 'já não existe' }); continue; }
    if (st.isSymbolicLink()) { skipped.push({ ...it, why: 'symlink — não mexo' }); continue; }
    // temp só é liberado DENTRO do tmpDir — categoria forjada não fura a proteção.
    if (it.category === 'temp') {
      if (!isUnder(path.resolve(it.path), path.resolve(tmpDir)) || SENSITIVE_NAME.test(it.path)
        || isProtected(it.path, { home })) {
        skipped.push({ ...it, why: 'temp fora da pasta temporária — recusado' }); continue;
      }
    } else {
      const allow = (it.category === 'downloads' || it.category === 'images')
        ? [path.join(home, 'Downloads'), path.join(home, 'Pictures'), path.join(home, 'Imagens')] : [];
      if (isProtected(it.path, { home, allowFileRoots: allow })) {
        skipped.push({ ...it, why: 'caminho protegido' }); continue;
      }
    }
    try {
      fs.rmSync(it.path, { recursive: true, force: false });
      deleted.push(it); freed += it.size;
    } catch (e) {
      skipped.push({ ...it, why: `erro: ${e.code ?? e.message}` });
    }
  }
  return { deleted, skipped, freed };
}

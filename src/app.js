// gavt — menu Ink. Dry-run primeiro, confirmação por categoria, nada sem OK.
import React, { useState, useEffect } from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import { scan, execute, formatBytes, CATEGORIES } from './core.js';
import { scanVirus } from './virus.js';

const h = React.createElement;
const lime = '#B7F04A';

function Header() {
  return h(Box, { flexDirection: 'column', marginBottom: 1 },
    h(Text, { bold: true, color: lime }, 'gavt', h(Text, { color: 'gray' }, '  limpar o PC sem apagar o que não deve')),
    h(Text, { color: 'gray' }, 'dry-run primeiro · confirmação por categoria · nada sem o seu OK'));
}

export function App({ onDone }) {
  const { exit } = useApp();
  const [screen, setScreen] = useState('menu'); // menu|scanning|pick|confirm|done
  const [cursor, setCursor] = useState(0);
  const [plan, setPlan] = useState(null);
  const [selected, setSelected] = useState(new Set());
  const [confirmIdx, setConfirmIdx] = useState(0);
  const [approved, setApproved] = useState([]);
  const [result, setResult] = useState(null);
  const [dots, setDots] = useState(0);

  const menu = ['Varrer o PC (só olhar, não apaga nada)', 'Limpar com confirmação por categoria', 'Buscar vírus (só reporta, nunca apaga)', 'Sair'];
  const [virus, setVirus] = useState(null);

  useEffect(() => {
    if (screen !== 'virus-scanning') return;
    const t = setInterval(() => setDots((d) => (d + 1) % 4), 250);
    scanVirus().then((r) => { setVirus(r); setScreen('virus-done'); })
      .catch(() => { setVirus(null); setScreen('virus-done'); });
    return () => clearInterval(t);
  }, [screen]);

  useEffect(() => {
    if (screen !== 'scanning') return;
    const t = setInterval(() => setDots((d) => (d + 1) % 4), 250);
    const work = setTimeout(() => {
      const p = scan();
      setPlan(p);
      setSelected(new Set(CATEGORIES.filter((c) => p.byCategory[c.id].items.length).map((c) => c.id)));
      setCursor(0);
      setScreen('pick');
    }, 50);
    return () => { clearInterval(t); clearTimeout(work); };
  }, [screen]);

  const cats = plan ? CATEGORIES.filter((c) => plan.byCategory[c.id].items.length) : [];
  const chosen = cats.filter((c) => selected.has(c.id));

  useInput((input, key) => {
    if (input === 'q' && screen === 'menu') { exit(); onDone?.(); return; }
    if (screen === 'menu') {
      if (key.upArrow) setCursor((c) => (c + menu.length - 1) % menu.length);
      if (key.downArrow) setCursor((c) => (c + 1) % menu.length);
      if (key.return) {
        if (cursor === 3) { exit(); onDone?.(); }
        else if (cursor === 2) setScreen('virus-scanning');
        else setScreen('scanning');
      }
    } else if (screen === 'pick') {
      if (key.upArrow) setCursor((c) => Math.max(0, c - 1));
      if (key.downArrow) setCursor((c) => Math.min(cats.length - 1, c + 1));
      if (input === ' ' && cats[cursor]) {
        const next = new Set(selected);
        next.has(cats[cursor].id) ? next.delete(cats[cursor].id) : next.add(cats[cursor].id);
        setSelected(next);
      }
      if (key.return && chosen.length) { setConfirmIdx(0); setApproved([]); setScreen('confirm'); }
      if (key.escape) setScreen('menu');
    } else if (screen === 'confirm') {
      const cat = chosen[confirmIdx];
      const next = (ok) => {
        const ap = ok ? [...approved, cat.id] : approved;
        if (confirmIdx + 1 < chosen.length) { setApproved(ap); setConfirmIdx(confirmIdx + 1); }
        else {
          const r = execute(plan, { confirm: ap.length > 0, categories: ap });
          setResult(r); setScreen('done');
        }
      };
      if (input === 's' || input === 'y') next(true);
      if (input === 'n' || key.escape) next(false);
    } else if (screen === 'virus-done') {
      if (key.return || key.escape) setScreen('menu');
      if (input === 'q') { exit(); onDone?.(); }
    } else if (screen === 'done') {
      if (key.return || input === 'q') { exit(); onDone?.(); }
    }
  });

  if (screen === 'menu') return h(Box, { flexDirection: 'column' }, h(Header),
    menu.map((m, i) => h(Text, { key: m, color: i === cursor ? lime : undefined, bold: i === cursor },
      `${i === cursor ? '›' : ' '} ${m}`)),
    h(Text, { color: 'gray' }, '\n↑↓ navegar · Enter escolher · q sair'));

  if (screen === 'virus-scanning') return h(Box, { flexDirection: 'column' }, h(Header),
    h(Text, null, `Buscando vírus${'.'.repeat(dots)}`, h(Text, { color: 'gray' }, '  (ClamAV + heurísticas — só reporta, nada é apagado)')));

  if (screen === 'virus-done') {
    if (!virus) return h(Box, { flexDirection: 'column' }, h(Header),
      h(Text, { color: 'red' }, '✗ A varredura de vírus falhou.'),
      h(Text, { color: 'gray' }, 'Enter volta'));
    return h(Box, { flexDirection: 'column' }, h(Header),
      h(Text, { bold: true }, virus.clean ? '✓ Nenhum sinal de vírus encontrado.' : `🛑 ${virus.findings.length} achado(s) — nada foi apagado:`),
      h(Text, { color: 'gray' }, virus.clamav.available ? 'ClamAV usado na varredura.' : 'ClamAV não instalado — heurísticas + linha a linha (sudo apt install clamav).'),
      virus.clamav.warning ? h(Text, { color: 'yellow' }, `⚠ ${virus.clamav.warning}`) : null,
      h(Text, { color: 'gray' }, `${virus.scanned} arquivos · ${virus.scannedLines ?? 0} linhas de código analisadas`),
      (virus.summary ?? []).slice(0, 6).map((g) => h(Text, { key: g.rule, color: g.severity === 'alta' ? 'red' : 'yellow' },
        `  ${g.label} — ${g.count} em ${g.files} arquivo(s)`)),
      virus.findings.slice(0, 8).map((f) => h(Box, { key: f.path + f.reason, flexDirection: 'column' },
        h(Text, { color: f.severity === 'alta' ? 'red' : 'yellow' }, `${f.severity === 'alta' ? '🛑' : '⚠'} [${f.severity}] ${f.path}`),
        h(Text, { color: 'gray' }, `    ${f.reason}`))),
      virus.findings.length > 8 ? h(Text, { color: 'gray' }, `… e mais ${virus.findings.length - 8} (resumo acima; lista completa: gavt virus --tudo)`) : null,
      h(Text, { color: 'gray' }, '\nConfira a origem de cada um. Enter volta · q sai'));
  }

  if (screen === 'scanning') return h(Box, { flexDirection: 'column' }, h(Header),
    h(Text, null, `Varrendo${'.'.repeat(dots)}`, h(Text, { color: 'gray' }, '  (só olhando — nada é apagado)')));

  if (screen === 'pick') {
    if (!cats.length) return h(Box, { flexDirection: 'column' }, h(Header),
      h(Text, { color: lime }, '✓ Nada pra limpar. PC já tá limpo.'),
      h(Text, { color: 'gray' }, 'Esc volta · q sai'));
    const total = chosen.reduce((a, c) => a + plan.byCategory[c.id].total, 0);
    return h(Box, { flexDirection: 'column' }, h(Header),
      h(Text, { bold: true }, `Dry-run: ${formatBytes(plan.total)} podem sair. Escolha as categorias:`),
      cats.map((c, i) => {
        const b = plan.byCategory[c.id];
        return h(Box, { key: c.id, flexDirection: 'column' },
          h(Text, { color: i === cursor ? lime : undefined, bold: i === cursor },
            `${i === cursor ? '›' : ' '} ${selected.has(c.id) ? '[x]' : '[ ]'} ${c.nome} — ${formatBytes(b.total)} (${b.items.length} itens)`),
          i === cursor ? b.items.slice(0, 5).map((it) =>
            h(Text, { key: it.path, color: 'gray' }, `      ${formatBytes(it.size)}  ${it.path}  · ${it.reason}`)) : null,
          i === cursor && b.items.length > 5
            ? h(Text, { color: 'gray' }, `      … e mais ${b.items.length - 5}`) : null);
      }),
      h(Text, null, `\nSelecionado: `, h(Text, { bold: true, color: lime }, formatBytes(total))),
      h(Text, { color: 'gray' }, 'Espaço marca/desmarca · Enter continua · Esc volta'));
  }

  if (screen === 'confirm') {
    const cat = chosen[confirmIdx];
    const b = plan.byCategory[cat.id];
    return h(Box, { flexDirection: 'column' }, h(Header),
      h(Text, { bold: true, color: 'yellow' }, `⚠ Apagar ${cat.nome}?`),
      h(Text, null, `${b.items.length} itens · libera ${formatBytes(b.total)} · definitivo`),
      b.items.slice(0, 8).map((it) => h(Text, { key: it.path, color: 'gray' }, `  ${it.path}`)),
      b.items.length > 8 ? h(Text, { color: 'gray' }, `  … e mais ${b.items.length - 8}`) : null,
      h(Text, null, '\n[s] sim, apaga   [n] não, pula esta categoria'));
  }

  // done
  return h(Box, { flexDirection: 'column' }, h(Header),
    h(Text, { bold: true, color: lime }, `✓ Pronto — liberou ${formatBytes(result.freed)}`),
    h(Text, null, `${result.deleted.length} itens apagados · ${result.skipped.length} pulados`),
    result.skipped.slice(0, 5).map((s) => h(Text, { key: s.path, color: 'gray' }, `  pulado: ${s.path} (${s.why})`)),
    h(Text, { color: 'gray' }, '\nEnter fecha'));
}

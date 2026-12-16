#!/usr/bin/env node
// gavt — limpar o PC sem apagar o que não deve.
import React from 'react';
import { render } from 'ink';
import { scan, execute, formatBytes, CATEGORIES } from '../src/core.js';
import { scanVirus, inspectFile } from '../src/virus.js';
import { analyzeFile, RULES, ALLOWLIST, RULES_VERSION } from '../src/antivirus.js';
import fs from 'node:fs';
import path from 'node:path';
import { App } from '../src/app.js';
import { Installer } from '../src/installer.js';
import { interativo, avisoSemTerminal } from '../src/terminal.js';
import { currentVersion } from '../src/installer.js';

const h = React.createElement;
const args = process.argv.slice(2);
const cmd = args.find((a) => !a.startsWith('-')) ?? null;
const flag = (n) => args.includes(n);

function printPlan(plan) {
  console.log('gavt — dry-run (nada foi apagado)\n');
  for (const c of CATEGORIES) {
    const b = plan.byCategory[c.id];
    if (!b.items.length) continue;
    console.log(`${c.nome}: ${formatBytes(b.total)} (${b.items.length} itens)`);
    for (const it of b.items.slice(0, 10)) console.log(`  ${formatBytes(it.size).padStart(9)}  ${it.path} · ${it.reason}`);
    if (b.items.length > 10) console.log(`  … e mais ${b.items.length - 10}`);
  }
  console.log(`\nTotal que pode sair: ${formatBytes(plan.total)}`);
}

if (flag('--version') || flag('-v') || cmd === 'version') {
  console.log(`gavt ${currentVersion() ?? '?'}`);
} else if (flag('--help') || flag('-h') || cmd === 'help') {
  console.log(`gavt — limpar o PC sem apagar o que não deve

Uso:
  gavt                 menu interativo (Ink)
  gavt scan            varre e mostra o dry-run (não apaga nada)
  gavt clean           dry-run; no terminal abre confirmação por categoria
  gavt clean --yes     apaga o plano (OK explícito, pra script)
  gavt virus           antivírus: ClamAV + heurísticas + análise linha a linha — só reporta
  gavt virus <caminho> analisa um arquivo/pasta específico
  gavt virus --regras  lista as regras, origens e a allowlist do antivírus
  gavt virus --tudo    lista todos os achados (padrão: resumo agrupado + principais)
  gavt install         instalador interativo (Ink)
  gavt update          atualiza pra versão nova do repo (limpa a antiga, dados intactos)
  gavt update --check  só confere se tem versão nova
  gavt --version

Categorias: ${CATEGORIES.map((c) => c.id).join(' · ')}
Protegido sempre: sistema, Documentos, Desktop, .ssh, .config, chaves e .env.`);
} else if (cmd === 'virus' && flag('--regras')) {
  console.log(`gavt antivírus — regras v${RULES_VERSION} (o que pode ser vírus)\n`);
  for (const r of RULES) console.log(`  [${r.categoria}] ${r.titulo} (+${r.pontos}) — ${r.motivo}\n      origem: ${r.origem}`);
  console.log('\nAllowlist (o que é preciso/legítimo, não vira acusação cheia)\n');
  for (const a of ALLOWLIST) console.log(`  ${a.titulo} (${a.efeito}) — ${a.motivo}\n      origem: ${a.origem}`);
  console.log('\nScore do arquivo: 70+ provável malicioso · 40+ suspeito · 15+ atenção. Combinações perigosas somam bônus.');
  console.log('Regras próprias do gavt (MIT), inspiradas em MITRE ATT&CK/CWE/OWASP — sem copiar assinatura de ninguém.');
  console.log('Atualizar regras: atualizar o gavt. Assinaturas do ClamAV: sudo freshclam.');
} else if (cmd === 'virus') {
  const alvo = args.slice(args.indexOf('virus') + 1).find((a) => !a.startsWith('-'));
  let r;
  if (alvo) {
    const p = path.resolve(alvo);
    const st = fs.existsSync(p) ? fs.lstatSync(p) : null;
    if (!st) { console.error(`✗ Não achei: ${alvo}\n💡 Confira o caminho e rode de novo.`); process.exit(1); }
    if (st.isFile()) {
      const av = analyzeFile(p, st);
      const findings = [...inspectFile(p, st), ...(av?.findings ?? []).map((f) => ({
        ...f, reason: `${f.line ? `linha ${f.line}: ` : ''}${f.reason}${f.excerpt ? ` — ${f.excerpt}` : ''}`,
      }))];
      r = { findings, scanned: 1, scannedLines: av?.lines ?? 0, skipped: 0,
        clamav: { available: false, warning: null }, clean: findings.length === 0,
        score: av?.score ?? null, verdict: av?.verdict ?? null };
    } else {
      r = await scanVirus({ roots: [p] });
    }
  } else {
    r = await scanVirus();
  }
  console.log('gavt virus — antivírus profundo (só reporta, nada é apagado)\n');
  if (!alvo || (alvo && r.clamav)) {
    console.log(r.clamav.available
      ? 'ClamAV: instalado e usado na varredura.'
      : 'ClamAV: não instalado (heurísticas + análise linha a linha). 💡 sudo apt install clamav');
    if (r.clamav.warning) console.log(`⚠ ${r.clamav.warning}`);
    if (r.clamav.error) console.log(`⚠ ${r.clamav.error}`);
  }
  console.log(`Arquivos olhados: ${r.scanned} · linhas de código analisadas: ${r.scannedLines ?? 0} · pulados: ${r.skipped}${r.cachedFiles ? ` · do cache: ${r.cachedFiles}` : ''}\n`);
  if (r.score !== null && r.score !== undefined) console.log(`Score do arquivo: ${r.score}/100 — ${r.verdict.texto}\n`);
  if (r.clean) console.log('✓ Nenhum sinal de vírus encontrado.');
  else {
    if (r.summary?.length) {
      console.log('Resumo agrupado:');
      for (const g of r.summary) console.log(`  ${g.severity === 'alta' ? '🛑' : '⚠'} ${g.label} — ${g.count} achado(s) em ${g.files} arquivo(s)`);
      console.log('');
    }
    const mostrar = flag('--tudo') ? r.findings : r.findings.slice(0, 30);
    for (const f of mostrar) console.log(`${f.severity === 'alta' ? '🛑' : '⚠'} [${f.severity}] ${f.path}\n    ${f.reason}`);
    if (mostrar.length < r.findings.length) console.log(`\n… e mais ${r.findings.length - mostrar.length} (resumo acima; lista completa: gavt virus --tudo)`);
    console.log(`\n${r.findings.length} achado(s). Nada foi apagado — confira a origem de cada um.`);
    console.log('💡 Na dúvida: não execute o arquivo. Score alto = provável malicioso.');
    process.exit(2);
  }
} else if (cmd === 'update') {
  const { updateGavt, UpdateError } = await import('../src/update.js');
  try {
    const r = await updateGavt({
      checkOnly: flag('--check'),
      onStep: (s) => console.log(`… ${s}`),
    });
    if (r.updated) console.log(`✓ gavt atualizado: v${r.oldVersion} → v${r.newVersion} (arquivos velhos removidos, seus dados intactos)`);
    else if (r.available) console.log(`⬆ Tem versão nova: v${r.oldVersion} → v${r.newVersion}. Rode \`gavt update\` pra atualizar.`);
    else console.log(`✓ Você já está na versão mais recente (v${r.oldVersion}).`);
  } catch (e) {
    console.error(`✗ ${e.message}`);
    if (e instanceof UpdateError && e.hint) console.error(`💡 Como corrigir: ${e.hint}`);
    process.exit(1);
  }
} else if (cmd === 'install') {
  if (interativo()) render(h(Installer));
  else {
    avisoSemTerminal();
    const { installSteps } = await import('../src/installer.js');
    for (const s of installSteps()) { s.run(); console.log(`✓ ${s.label}`); }
  }
} else if (cmd === 'scan' || (cmd === 'clean' && !interativo() && !flag('--yes'))) {
  if (cmd === 'clean') avisoSemTerminal();
  printPlan(scan());
  if (cmd === 'clean') console.log('\n💡 Pra apagar: rode `gavt` no terminal (confirma por categoria) ou `gavt clean --yes`.');
} else if (cmd === 'clean' && flag('--yes')) {
  const cats = args.filter((a) => CATEGORIES.some((c) => c.id === a));
  const plan = scan();
  const r = execute(plan, { confirm: true, categories: cats.length ? cats : null });
  console.log(`✓ Liberou ${formatBytes(r.freed)} (${r.deleted.length} itens, ${r.skipped.length} pulados)`);
  for (const s of r.skipped) console.log(`  pulado: ${s.path} (${s.why})`);
} else if (!cmd || cmd === 'clean') {
  if (!interativo()) { avisoSemTerminal(); printPlan(scan()); }
  else render(h(App));
} else {
  console.error(`✗ Comando desconhecido: ${cmd}\n💡 Rode \`gavt --help\` pra ver os comandos.`);
  process.exit(1);
}

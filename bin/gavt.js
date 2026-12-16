#!/usr/bin/env node
// gavt — limpar o PC sem apagar o que não deve.
import React from 'react';
import { render } from 'ink';
import { scan, execute, formatBytes, CATEGORIES } from '../src/core.js';
import { App } from '../src/app.js';
import { Installer } from '../src/installer.js';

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
  console.log('gavt 0.1.0');
} else if (flag('--help') || flag('-h') || cmd === 'help') {
  console.log(`gavt — limpar o PC sem apagar o que não deve

Uso:
  gavt                 menu interativo (Ink)
  gavt scan            varre e mostra o dry-run (não apaga nada)
  gavt clean           dry-run; no terminal abre confirmação por categoria
  gavt clean --yes     apaga o plano (OK explícito, pra script)
  gavt install         instalador interativo (Ink)
  gavt --version

Categorias: ${CATEGORIES.map((c) => c.id).join(' · ')}
Protegido sempre: sistema, Documentos, Desktop, .ssh, .config, chaves e .env.`);
} else if (cmd === 'install') {
  if (process.stdout.isTTY) render(h(Installer));
  else { const { installSteps } = await import('../src/installer.js'); for (const s of installSteps()) { s.run(); console.log(`✓ ${s.label}`); } }
} else if (cmd === 'scan' || (cmd === 'clean' && !process.stdout.isTTY && !flag('--yes'))) {
  printPlan(scan());
  if (cmd === 'clean') console.log('\n💡 Pra apagar: rode `gavt` no terminal (confirma por categoria) ou `gavt clean --yes`.');
} else if (cmd === 'clean' && flag('--yes')) {
  const cats = args.filter((a) => CATEGORIES.some((c) => c.id === a));
  const plan = scan();
  const r = execute(plan, { confirm: true, categories: cats.length ? cats : null });
  console.log(`✓ Liberou ${formatBytes(r.freed)} (${r.deleted.length} itens, ${r.skipped.length} pulados)`);
  for (const s of r.skipped) console.log(`  pulado: ${s.path} (${s.why})`);
} else if (!cmd || cmd === 'clean') {
  if (!process.stdout.isTTY) { printPlan(scan()); }
  else render(h(App));
} else {
  console.error(`✗ Comando desconhecido: ${cmd}\n💡 Rode \`gavt --help\` pra ver os comandos.`);
  process.exit(1);
}

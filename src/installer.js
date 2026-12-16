// Instalador do gavt em Ink — tela interativa de instalação.
// Cria o comando `gavt` em ~/.local/bin e ajusta o PATH, sem admin.
import React, { useState } from 'react';
import { Box, Text, useInput, useApp, render } from 'ink';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const h = React.createElement;
const lime = '#B7F04A';
const here = path.dirname(fileURLToPath(import.meta.url));
export const BIN_SRC = path.resolve(here, '../bin/gavt.js');

export function installSteps(home = os.homedir()) {
  const binDir = path.join(home, '.local/bin');
  const target = path.join(binDir, 'gavt');
  const rc = fs.existsSync(path.join(home, '.zshrc')) ? '.zshrc' : '.bashrc';
  const pathLine = 'export PATH="$HOME/.local/bin:$PATH"';
  const rcPath = path.join(home, rc);
  const rcHas = fs.existsSync(rcPath) && fs.readFileSync(rcPath, 'utf8').includes('.local/bin');
  return [
    { id: 'link', label: `Criar comando ${target}`, run() {
      fs.mkdirSync(binDir, { recursive: true });
      try { fs.unlinkSync(target); } catch {}
      fs.symlinkSync(BIN_SRC, target);
      fs.chmodSync(BIN_SRC, 0o755);
    } },
    { id: 'path', label: rcHas ? `PATH já ok em ~/${rc}` : `Adicionar ~/.local/bin ao PATH (~/${rc})`, run() {
      if (!rcHas) fs.appendFileSync(rcPath, `\n# gavt\n${pathLine}\n`);
    } },
  ];
}

export function Installer({ onDone }) {
  const { exit } = useApp();
  const [state, setState] = useState('ask'); // ask|doing|done|error|cancelled
  const [doneSteps, setDoneSteps] = useState([]);
  const [error, setError] = useState(null);
  const steps = installSteps();

  useInput((input, key) => {
    if (state === 'ask') {
      if (key.return || input === 's') {
        setState('doing');
        try {
          const done = [];
          for (const s of steps) { s.run(); done.push(s.id); setDoneSteps([...done]); }
          setState('done');
        } catch (e) { setError(e.message); setState('error'); }
      }
      if (input === 'n' || key.escape || input === 'q') { setState('cancelled'); }
    } else if (key.return || input === 'q') { exit(); onDone?.(state === 'done'); }
  });

  return h(Box, { flexDirection: 'column' },
    h(Text, { bold: true, color: lime }, 'gavt', h(Text, { color: 'gray' }, '  instalador')),
    h(Text, { color: 'gray' }, 'Limpar o PC sem apagar o que não deve.\n'),
    steps.map((s) => h(Text, { key: s.id },
      state === 'done' || doneSteps.includes(s.id)
        ? h(Text, { color: lime }, '✓ ') : h(Text, { color: 'gray' }, '· '), s.label)),
    state === 'ask' ? h(Text, null, '\nEnter instala · n cancela') : null,
    state === 'doing' ? h(Text, null, '\nInstalando…') : null,
    state === 'done' ? h(Box, { flexDirection: 'column' },
      h(Text, { bold: true, color: lime }, '\n✓ gavt instalado!'),
      h(Text, null, 'Abra um terminal novo e rode: ', h(Text, { bold: true }, 'gavt')),
      h(Text, { color: 'gray' }, 'Enter fecha')) : null,
    state === 'cancelled' ? h(Text, { color: 'yellow' }, '\nInstalação cancelada — nada foi alterado. Enter fecha.') : null,
    state === 'error' ? h(Text, { color: 'red' }, `\n✗ Não consegui instalar: ${error}\n💡 Confira permissão em ~/.local/bin e tente de novo. Enter fecha.`) : null);
}

// Executado direto: node src/installer.js
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.stdout.isTTY) {
    // Sem terminal: instala direto, sem tela.
    for (const s of installSteps()) { s.run(); console.log(`✓ ${s.label}`); }
    console.log('✓ gavt instalado! Rode: gavt');
  } else {
    render(h(Installer));
  }
}

// Instalador do gavt em Ink — tela interativa de instalação.
// Cria o comando `gavt` em ~/.local/bin e ajusta o PATH, sem admin.
// Nunca toca nos dados do usuário (~/.config/gavt, Documentos etc.):
// só mexe no comando, na linha de PATH que ele mesmo adicionou e,
// ao atualizar, nos arquivos da instalação antiga do próprio gavt.
import React, { useState, useEffect } from 'react';
import { Box, Text, useInput, useApp, render } from 'ink';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { interativo, avisoSemTerminal } from './terminal.js';

const h = React.createElement;
const lime = '#B7F04A';
const here = path.dirname(fileURLToPath(import.meta.url));
export const BIN_SRC = path.resolve(here, '../bin/gavt.js');
const PATH_LINE = 'export PATH="$HOME/.local/bin:$PATH"';

export function installDir(home = os.homedir()) {
  return path.join(home, '.local/share/gavt');
}

// Versão de uma instalação anterior, se existir (pra mostrar "atualizando").
export function detectOldVersion(home = os.homedir()) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(installDir(home), 'package.json'), 'utf8'));
    return pkg.name === 'gavt' && typeof pkg.version === 'string' ? pkg.version : null;
  } catch { return null; }
}

export function currentVersion() {
  try {
    return JSON.parse(fs.readFileSync(path.resolve(here, '../package.json'), 'utf8')).version;
  } catch { return null; }
}

// Erro com correção: traduz o código do sistema pra um próximo passo claro.
export function errorHint(err, stepId) {
  const code = err?.code;
  if (code === 'EACCES' || code === 'EPERM')
    return 'Sem permissão pra escrever em ~/.local. Confira o dono da pasta (ls -ld ~/.local ~/.local/bin) e rode de novo — não precisa de sudo.';
  if (code === 'ENOSPC')
    return 'Disco cheio. Libere um pouco de espaço e rode o instalador de novo.';
  if (code === 'EROFS')
    return 'Sistema de arquivos somente leitura em ~/.local. Verifique se a home está montada pra escrita.';
  if (stepId === 'verify')
    return 'O comando foi criado mas não respondeu. Rode `node ~/.local/share/gavt/bin/gavt.js --version` pra ver o erro e confira se o Node é 18+.';
  if (stepId === 'node')
    return 'Instale o Node 18+ em https://nodejs.org e rode o instalador de novo.';
  return 'Rode o instalador de novo; se repetir, confira permissão em ~/.local/bin e se o Node é 18+.';
}

export function installSteps(home = os.homedir()) {
  const binDir = path.join(home, '.local/bin');
  const target = path.join(binDir, 'gavt');
  const rc = fs.existsSync(path.join(home, '.zshrc')) ? '.zshrc' : '.bashrc';
  const rcPath = path.join(home, rc);
  const rcText = fs.existsSync(rcPath) ? fs.readFileSync(rcPath, 'utf8') : '';
  const rcHas = rcText.includes('.local/bin');
  const oldVersion = detectOldVersion(home);
  const version = currentVersion();
  const nodeMajor = Number(process.versions.node.split('.')[0]);

  return [
    { id: 'node', label: `Verificar o Node.js (v${process.versions.node})`,
      detail: 'o gavt precisa do Node 18 ou mais novo',
      run() {
        if (nodeMajor < 18) {
          const e = new Error(`Node ${nodeMajor} é antigo; o gavt precisa do 18+.`);
          e.code = 'ENODEOLD';
          throw e;
        }
      } },
    { id: 'old', label: oldVersion && oldVersion !== version
        ? `Limpar a instalação antiga (v${oldVersion} → v${version})`
        : 'Conferir instalação anterior',
      detail: 'só arquivos do próprio gavt; seus dados ficam intactos',
      run() {
        // Comando antigo apontando pra lugar que não existe mais: sai da frente.
        // Arquivo comum (não symlink) nunca é apagado — vira backup ao lado.
        try {
          const st = fs.lstatSync(target);
          if (st.isSymbolicLink()) {
            const dest = fs.readlinkSync(target);
            if (path.resolve(binDir, dest) !== BIN_SRC) fs.unlinkSync(target);
          }
        } catch { /* não existe: nada a limpar */ }
      } },
    { id: 'link', label: `Criar o comando ${target.replace(home, '~')}`,
      detail: 'atalho pro gavt, sem admin',
      run() {
        fs.mkdirSync(binDir, { recursive: true });
        try {
          const st = fs.lstatSync(target);
          if (st.isSymbolicLink()) fs.unlinkSync(target);
          else fs.renameSync(target, `${target}.antes-do-gavt`);
        } catch { /* não existe ainda */ }
        fs.symlinkSync(BIN_SRC, target);
        fs.chmodSync(BIN_SRC, 0o755);
      } },
    { id: 'path', label: rcHas ? `PATH já ok em ~/${rc}` : `Adicionar ~/.local/bin ao PATH (~/${rc})`,
      detail: 'pra rodar `gavt` de qualquer pasta',
      run() {
        const text = fs.existsSync(rcPath) ? fs.readFileSync(rcPath, 'utf8') : '';
        if (!text.includes('.local/bin')) {
          fs.appendFileSync(rcPath, `\n# gavt\n${PATH_LINE}\n`);
          return;
        }
        // Instalador rodado várias vezes não duplica a nossa linha.
        const lines = text.split('\n');
        let seen = false;
        const deduped = lines.filter((l) => {
          if (l.trim() !== PATH_LINE) return true;
          if (seen) return false;
          seen = true;
          return true;
        });
        if (deduped.length !== lines.length) fs.writeFileSync(rcPath, deduped.join('\n'));
      } },
    { id: 'verify', label: 'Testar o comando instalado',
      detail: 'roda `gavt --version` pra confirmar',
      run() {
        const out = execFileSync(process.execPath, [BIN_SRC, '--version'], { encoding: 'utf8', timeout: 10000 });
        if (!out.trim().startsWith('gavt')) throw new Error(`resposta inesperada: ${out.trim()}`);
      } },
  ];
}

// Roda os passos em ordem, avisando o progresso (pra tela e pra script).
// onProgress({ index, total, step, status: 'doing'|'done'|'error', error? })
export async function runInstall({ home = os.homedir(), onProgress } = {}) {
  const steps = installSteps(home);
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    onProgress?.({ index: i, total: steps.length, step, status: 'doing' });
    try {
      step.run();
    } catch (err) {
      onProgress?.({ index: i, total: steps.length, step, status: 'error', error: err });
      err.stepId = step.id;
      err.hint = errorHint(err, step.id);
      throw err;
    }
    onProgress?.({ index: i, total: steps.length, step, status: 'done' });
    // Respiro mínimo pra tela mostrar o passo (só quando há quem olhe).
    if (onProgress) await new Promise((r) => setTimeout(r, 120));
  }
  return steps;
}

const SPINNER = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

export function Installer({ onDone }) {
  const { exit } = useApp();
  const [state, setState] = useState('ask'); // ask|doing|done|error|cancelled
  const [steps] = useState(() => installSteps());
  const [doneIds, setDoneIds] = useState([]);
  const [current, setCurrent] = useState(-1);
  const [failure, setFailure] = useState(null); // { step, message, hint }
  const [frame, setFrame] = useState(0);
  const version = currentVersion();

  useEffect(() => {
    if (state !== 'doing') return;
    const t = setInterval(() => setFrame((f) => f + 1), 80);
    return () => clearInterval(t);
  }, [state]);

  const start = () => {
    setState('doing');
    setFailure(null);
    setDoneIds([]);
    runInstall({
      onProgress: ({ index, step, status, error }) => {
        if (status === 'doing') setCurrent(index);
        if (status === 'done') setDoneIds((d) => [...d, step.id]);
        if (status === 'error') setFailure({ step, message: error.message, hint: errorHint(error, step.id) });
      },
    }).then(() => { setCurrent(-1); setState('done'); })
      .catch(() => { setCurrent(-1); setState('error'); });
  };

  useInput((input, key) => {
    if (state === 'ask') {
      if (key.return || input === 's') start();
      if (input === 'n' || key.escape || input === 'q') setState('cancelled');
    } else if (state === 'error' && input === 'r') {
      start();
    } else if (state !== 'doing' && (key.return || input === 'q')) {
      exit();
      onDone?.(state === 'done');
    }
  });

  const pct = Math.round((doneIds.length / steps.length) * 100);
  const bar = '█'.repeat(Math.round(pct / 5)) + '░'.repeat(20 - Math.round(pct / 5));

  return h(Box, { flexDirection: 'column', borderStyle: 'round', borderColor: lime, paddingX: 2, paddingY: 1 },
    h(Text, { bold: true, color: lime }, '🧹 gavt', version ? h(Text, { color: 'gray' }, `  v${version} · instalador`) : null),
    h(Text, { color: 'gray' }, 'Limpar o PC sem apagar o que não deve.'),
    h(Text, { color: 'gray' }, 'Sem admin · seus arquivos e config não são tocados.\n'),
    steps.map((s, i) => {
      const done = state === 'done' || doneIds.includes(s.id);
      const doing = state === 'doing' && current === i;
      const failed = state === 'error' && failure?.step.id === s.id;
      const icon = failed ? h(Text, { color: 'red', bold: true }, '✗ ')
        : done ? h(Text, { color: lime, bold: true }, '✓ ')
        : doing ? h(Text, { color: lime }, `${SPINNER[frame % SPINNER.length]} `)
        : h(Text, { color: 'gray' }, '· ');
      return h(Box, { key: s.id, flexDirection: 'column' },
        h(Text, { color: done || doing ? undefined : 'gray' }, icon, s.label),
        doing || state === 'ask' ? h(Text, { color: 'gray' }, `    ${s.detail}`) : null);
    }),
    state === 'doing' || state === 'done'
      ? h(Text, { color: lime }, `\n[${bar}] ${pct}%`)
      : null,
    state === 'ask' ? h(Text, { bold: true }, '\nEnter instala · n cancela sem alterar nada') : null,
    state === 'done' ? h(Box, { flexDirection: 'column' },
      h(Text, { bold: true, color: lime }, '\n✓ gavt instalado!'),
      h(Text, null, 'Abra um terminal novo e rode: ', h(Text, { bold: true }, 'gavt')),
      h(Text, { color: 'gray' }, 'Enter fecha')) : null,
    state === 'cancelled' ? h(Text, { color: 'yellow' }, '\nInstalação cancelada — nada foi alterado. Enter fecha.') : null,
    state === 'error' && failure ? h(Box, { flexDirection: 'column' },
      h(Text, { color: 'red', bold: true }, `\n✗ Não consegui: ${failure.step.label}`),
      h(Text, { color: 'red' }, `  ${failure.message}`),
      h(Text, null, `💡 Como corrigir: ${failure.hint}`),
      h(Text, { color: 'gray' }, 'r tenta de novo · Enter fecha')) : null);
}

// Executado direto: node src/installer.js
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!interativo()) {
    // Sem terminal interativo: instala direto, mostrando cada passo.
    avisoSemTerminal();
    runInstall({
      onProgress: ({ index, total, step, status }) => {
        if (status === 'done') console.log(`✓ [${index + 1}/${total}] ${step.label}`);
      },
    }).then(() => console.log('✓ gavt instalado! Rode: gavt'))
      .catch((err) => {
        console.error(`✗ Não consegui instalar: ${err.message}`);
        console.error(`💡 Como corrigir: ${err.hint ?? errorHint(err, err.stepId)}`);
        process.exit(1);
      });
  } else {
    render(h(Installer));
  }
}

// O menu Ink precisa de stdin em raw mode: só abre com terminal de verdade
// dos dois lados. Sem isso (pipe, redirect, CI), cai pro modo texto.
export function interativo(stdin = process.stdin, stdout = process.stdout) {
  return Boolean(stdin?.isTTY && stdout?.isTTY && typeof stdin.setRawMode === 'function');
}

export function avisoSemTerminal() {
  console.error('⚠ Sem terminal interativo — abrindo em modo texto, sem menu.');
  console.error('💡 Pra usar o menu, rode `gavt` direto num terminal (sem pipe nem redirect).');
}

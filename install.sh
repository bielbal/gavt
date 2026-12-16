#!/bin/sh
# gavt — instalador de 1 comando:
#   curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh
set -eu

DEST="${GAVT_HOME:-$HOME/.local/share/gavt}"
TARBALL="${GAVT_TARBALL_URL:-https://codeload.github.com/bielbal/gavt/tar.gz/refs/heads/main}"

case "$DEST" in
  */gavt) ;;
  *) echo "✗ GAVT_HOME inválido (precisa terminar em /gavt): $DEST" >&2; exit 1 ;;
esac
[ "$DEST" != "$HOME" ] && [ "$DEST" != "/" ] || { echo "✗ Destino perigoso: $DEST" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$HOME/.local/bin/gavt"
  rm -rf "$DEST"
  echo "✓ gavt removido (seus arquivos não foram tocados)."
  exit 0
fi

command -v node >/dev/null 2>&1 || {
  echo "✗ Node.js não encontrado." >&2
  echo "💡 Instale o Node 18+ em https://nodejs.org e rode de novo." >&2
  exit 1
}
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[ "$NODE_MAJOR" -ge 18 ] || { echo "✗ Node $NODE_MAJOR é antigo; o gavt precisa do 18+." >&2; exit 1; }

# Rodando de dentro do repo clonado? Instala daqui mesmo.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || echo "")
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/package.json" ] && [ "$SCRIPT_DIR" != "$DEST" ]; then
  mkdir -p "$DEST"
  cp -R "$SCRIPT_DIR/package.json" "$SCRIPT_DIR/bin" "$SCRIPT_DIR/src" "$DEST/"
else
  echo "Baixando o gavt…"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL "$TARBALL" -o "$TMP/gavt.tar.gz"
  tar -xzf "$TMP/gavt.tar.gz" -C "$TMP"
  SRC=$(find "$TMP" -maxdepth 1 -type d -name 'gavt-*' | head -1)
  [ -n "$SRC" ] && [ -f "$SRC/package.json" ] || { echo "✗ Download inválido." >&2; exit 1; }
  mkdir -p "$DEST"
  cp -R "$SRC/package.json" "$SRC/bin" "$SRC/src" "$DEST/"
fi

cd "$DEST"
npm install --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null

# Tela de instalação em Ink (se tiver terminal); senão, direto.
if [ -t 1 ]; then
  node "$DEST/src/installer.js"
else
  mkdir -p "$HOME/.local/bin"
  ln -sf "$DEST/bin/gavt.js" "$HOME/.local/bin/gavt"
  chmod +x "$DEST/bin/gavt.js"
  echo "✓ gavt instalado! Rode: gavt"
fi

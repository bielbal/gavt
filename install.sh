#!/bin/sh
# gavt — instalador de 1 comando:
#   curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh
# Instala/atualiza em ~/.local/share/gavt, sem admin, limpando a versão
# antiga do próprio gavt — sem tocar nos seus arquivos nem na sua config.
set -eu

DEST="${GAVT_HOME:-$HOME/.local/share/gavt}"
TARBALL="${GAVT_TARBALL_URL:-https://codeload.github.com/bielbal/gavt/tar.gz/refs/heads/main}"
TOTAL=6

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  LIME=$(printf '\033[38;2;183;240;74m'); RED=$(printf '\033[31m')
  GRAY=$(printf '\033[90m'); BOLD=$(printf '\033[1m'); OFF=$(printf '\033[0m')
else
  LIME=""; RED=""; GRAY=""; BOLD=""; OFF=""
fi

step() { printf '%s[%s/%s]%s %s\n' "$LIME" "$1" "$TOTAL" "$OFF" "$2"; }
ok()   { printf '%s✓%s %s\n' "$LIME" "$OFF" "$1"; }
fail() { # fail "o que deu errado" "como corrigir"
  printf '%s✗ %s%s\n' "$RED" "$1" "$OFF" >&2
  printf '💡 Como corrigir: %s\n' "$2" >&2
  exit 1
}

printf '%s🧹 gavt — instalador%s\n' "$BOLD$LIME" "$OFF"
printf '%sLimpar o PC sem apagar o que não deve. Sem admin; seus dados ficam intactos.%s\n\n' "$GRAY" "$OFF"

case "$DEST" in
  */gavt) ;;
  *) fail "GAVT_HOME inválido: $DEST" "ele precisa terminar em /gavt (ex.: ~/.local/share/gavt)." ;;
esac
[ "$DEST" != "$HOME" ] && [ "$DEST" != "/" ] || fail "Destino perigoso: $DEST" "use o padrão ~/.local/share/gavt."

if [ "${1:-}" = "--uninstall" ]; then
  step 1 "Removendo o comando e a instalação do gavt"
  # Só remove o comando se ele for o atalho do gavt (symlink).
  if [ -L "$HOME/.local/bin/gavt" ]; then rm -f "$HOME/.local/bin/gavt"; fi
  rm -rf "$DEST"
  # Tira só a linha de PATH que o instalador adicionou.
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$rc" ] && grep -q '^# gavt$' "$rc"; then
      grep -v '^# gavt$' "$rc" | grep -v '^export PATH="\$HOME/.local/bin:\$PATH"$' > "$rc.gavt-tmp" || true
      mv "$rc.gavt-tmp" "$rc"
    fi
  done
  ok "gavt removido. Seus arquivos e config não foram tocados."
  exit 0
fi

step 1 "Conferindo o Node.js"
command -v node >/dev/null 2>&1 || fail "Node.js não encontrado." "instale o Node 18+ em https://nodejs.org e rode de novo."
command -v npm >/dev/null 2>&1 || fail "npm não encontrado." "ele vem junto com o Node — reinstale o Node 18+ em https://nodejs.org."
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[ "$NODE_MAJOR" -ge 18 ] || fail "Node $NODE_MAJOR é antigo; o gavt precisa do 18+." "atualize o Node em https://nodejs.org e rode de novo."
ok "Node $(node --version)"

# Monta a versão nova numa pasta temporária ao lado do destino.
# Só troca no final: se algo falhar no meio, a instalação atual fica intacta.
PARENT=$(dirname "$DEST")
mkdir -p "$PARENT"
STAGE=$(mktemp -d "$PARENT/.gavt-novo.XXXXXX")
BACKUP=""
TMP=""
cleanup() {
  rm -rf "$STAGE"
  [ -n "$TMP" ] && rm -rf "$TMP"
  # Se a troca falhou no meio, devolve a instalação antiga.
  if [ -n "$BACKUP" ] && [ -d "$BACKUP" ] && [ ! -d "$DEST" ]; then mv "$BACKUP" "$DEST"; fi
  [ -n "$BACKUP" ] && rm -rf "$BACKUP"
  return 0
}
trap cleanup EXIT

# Rodando de dentro do repo clonado? Instala daqui mesmo. Senão, baixa.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || echo "")
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/package.json" ] && [ "$SCRIPT_DIR" != "$DEST" ] \
   && [ "$(node -p "require('$SCRIPT_DIR/package.json').name" 2>/dev/null || echo '')" = "gavt" ]; then
  step 2 "Usando os arquivos desta pasta"
  SRC="$SCRIPT_DIR"
else
  step 2 "Baixando o gavt"
  command -v curl >/dev/null 2>&1 || fail "curl não encontrado." "instale o curl (ex.: sudo apt install curl) e rode de novo."
  command -v tar >/dev/null 2>&1 || fail "tar não encontrado." "instale o tar (ex.: sudo apt install tar) e rode de novo."
  TMP=$(mktemp -d)
  curl -fsSL "$TARBALL" -o "$TMP/gavt.tar.gz" \
    || fail "Não consegui baixar o gavt." "confira sua internet e rode de novo; o endereço é $TARBALL"
  # Pacote com caminho absoluto ou ../ não é extraído.
  if tar -tzf "$TMP/gavt.tar.gz" | grep -Eq '^/|(^|/)\.\.(/|$)'; then
    fail "Download suspeito (caminhos fora da pasta)." "baixe de novo do endereço oficial: https://github.com/bielbal/gavt"
  fi
  tar -xzf "$TMP/gavt.tar.gz" -C "$TMP" || fail "Download corrompido." "rode de novo — provavelmente a conexão caiu no meio."
  SRC=$(find "$TMP" -maxdepth 1 -type d -name 'gavt-*' | head -1)
  [ -n "$SRC" ] && [ -f "$SRC/package.json" ] \
    || fail "Download inválido (sem package.json)." "rode de novo; se repetir, baixe do GitHub: https://github.com/bielbal/gavt"
  ok "Download pronto"
fi

[ "$(node -p "require('$SRC/package.json').name" 2>/dev/null || echo '')" = "gavt" ] \
  || fail "Os arquivos baixados não são do gavt." "baixe do endereço oficial: https://github.com/bielbal/gavt"
VERSION=$(node -p "require('$SRC/package.json').version" 2>/dev/null || echo '?')

step 3 "Preparando o gavt v$VERSION"
cp -R "$SRC/package.json" "$SRC/bin" "$SRC/src" "$STAGE/"
[ -f "$SRC/package-lock.json" ] && cp "$SRC/package-lock.json" "$STAGE/"
[ -f "$SRC/README.md" ] && cp "$SRC/README.md" "$STAGE/"
[ -f "$SRC/LICENSE" ] && cp "$SRC/LICENSE" "$STAGE/"
chmod +x "$STAGE/bin/gavt.js"

step 4 "Instalando dependências (Ink/React)"
cd "$STAGE"
if [ -f package-lock.json ]; then
  npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 \
    || npm install --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null \
    || fail "Não consegui instalar as dependências." "confira sua internet e rode de novo; se for permissão, veja o dono de ~/.local."
else
  npm install --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null \
    || fail "Não consegui instalar as dependências." "confira sua internet e rode de novo; se for permissão, veja o dono de ~/.local."
fi
ok "Dependências prontas"

step 5 "Trocando a versão antiga pela nova"
if [ -d "$DEST" ]; then
  OLD_VERSION=$(node -p "require('$DEST/package.json').version" 2>/dev/null || echo '?')
  # O que não é arquivo do gavt dentro da pasta antiga é preservado.
  for entry in "$DEST"/* "$DEST"/.[!.]*; do
    [ -e "$entry" ] || continue
    case "$(basename "$entry")" in
      package.json|package-lock.json|bin|src|node_modules|README.md|LICENSE) ;;
      *) cp -R "$entry" "$STAGE/" ;;
    esac
  done
  BACKUP=$(mktemp -d "$PARENT/.gavt-antigo.XXXXXX")
  rmdir "$BACKUP"
  mv "$DEST" "$BACKUP"
  if ! mv "$STAGE" "$DEST"; then
    mv "$BACKUP" "$DEST"; BACKUP=""
    fail "Não consegui trocar a instalação." "a versão antiga foi mantida; confira permissão em $PARENT e rode de novo."
  fi
  rm -rf "$BACKUP"; BACKUP=""
  ok "Atualizado: v$OLD_VERSION → v$VERSION (arquivos velhos removidos, seus dados intactos)"
else
  mv "$STAGE" "$DEST" || fail "Não consegui criar $DEST." "confira permissão em $PARENT e rode de novo."
  ok "Instalado em ${DEST#"$HOME"/}"
fi
# STAGE virou DEST; o cleanup não deve apagar a instalação.
STAGE=$(mktemp -d "$PARENT/.gavt-novo.XXXXXX")

step 6 "Criando o comando e ajustando o PATH"
# Tela Ink se tiver terminal; sem terminal, o próprio installer.js instala
# direto mostrando cada passo. Erro aqui já vem com a correção.
node "$DEST/src/installer.js" \
  || fail "A instalação parou no passo final." "rode \`node $DEST/src/installer.js\` pra ver o passo e a correção."

printf '\n%s✓ gavt v%s pronto!%s Abra um terminal novo e rode: %sgavt%s\n' "$BOLD$LIME" "$VERSION" "$OFF" "$BOLD" "$OFF"

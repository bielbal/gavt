# Segurança do gavt

Um limpador de PC é, por natureza, um programa que apaga arquivos. O gavt foi
desenhado pra que apagar o que não deve seja estruturalmente difícil:

## Garantias

1. **Dry-run por construção** — a varredura (`scan`) só monta um plano;
   ela não tem código de exclusão. Apagar é outra função, separada.
2. **Nada sem OK explícito** — `execute` sem `confirm: true` não apaga nada.
   No menu, cada categoria pede confirmação separada. Em script, `--yes`
   é o OK explícito; sem terminal e sem `--yes`, só mostra o plano.
3. **Lista protegida** — sistema (`/etc`, `/usr`, `/boot`, `/sys`…),
   Documentos, Desktop, home em si, `.ssh`, `.gnupg`, `.config`, `.aws`,
   `.kube`, `.docker`, chaves (`.pem`, `.key`, `id_*`), `.env` e
   `credentials*` nunca entram no plano.
4. **Revalidação na execução** — cada caminho do plano é checado de novo
   na hora de apagar. Plano adulterado apontando pra Documentos é recusado
   (há teste disso).
5. **Symlinks intocados** — nunca segue, nunca apaga. Um link dentro do
   cache apontando pra Documentos não apaga o alvo (há teste disso).
6. **Só os seus temporários** — em `/tmp`, só arquivos do seu usuário e
   com +1 dia.
7. **Escopo por categoria** — cada categoria só olha as próprias raízes
   (cache só em `~/.cache`, downloads só arquivos diretos em `~/Downloads`
   com +30 dias, imagens só arquivos de imagem, duplicada mantém 1 cópia).
8. **Instalador sem admin** — instala em `~/.local/share/gavt`, comando em
   `~/.local/bin`, PATH no seu `~/.bashrc`/`~/.zshrc`. Mostra os passos
   antes (tela Ink) e dá pra cancelar sem alterar nada.
9. **Sem rede no uso** — o gavt não envia nada pra lugar nenhum. A única
   rede é o download no `install.sh` e o `npm install` das dependências
   (Ink/React), com `--ignore-scripts`.
10. **Buscador de vírus só reporta** — `src/virus.js` não tem código de
    exclusão. O ClamAV (open source, se instalado) roda via `execFile`
    sem shell e **sem `--remove`**; as heurísticas só leem os primeiros
    512 bytes (magic bytes) e metadados. Symlink nunca é seguido e
    segredos (`.env`, chaves) nem são abertos na varredura.

## Limites honestos

- Apagar é **definitivo** (não vai pra lixeira — limpar a lixeira é uma das
  categorias). O dry-run + confirmação por categoria é a rede de segurança.
- Cache de app em uso pode ser recriado pelo app; fechar o app antes ajuda.
- `node_modules` apagado precisa de `npm install` pra voltar.
- Imagem "grande" é só um critério de tamanho — confira a lista no dry-run
  antes de confirmar a categoria.
- Windows ainda não é suportado.

## Achados

| ID | Descrição | Status |
|---|---|---|
| GAVT-2026-001 | Raiz `/` na lista protegida marcava tudo como protegido (nada limpava) | Corrigido + teste |
| GAVT-2026-002 | Symlink no cache poderia apagar alvo protegido | Bloqueado por desenho + teste |
| GAVT-2026-003 | Plano adulterado poderia apagar Documentos | Revalidação na execução + teste |
| GAVT-2026-004 | Plano forjado com categoria `temp` furava a lista protegida na execução | Corrigido: temp só dentro do tmpDir e nunca protegido + regressão |
| GAVT-2026-005 | `--uninstall` fazia `rm -rf` no destino sem validar (`GAVT_HOME` perigoso) | Corrigido: destino precisa terminar em `/gavt` e não pode ser `/` nem a home |

Nenhum achado aberto conhecido.

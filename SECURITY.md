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
   antes (tela Ink, com progresso) e dá pra cancelar sem alterar nada.
   Atualizar monta a versão nova ao lado e só troca no final (se falhar, a
   antiga fica); arquivos velhos do gavt são removidos, o que não é do gavt
   na pasta e a sua config são preservados. Pacote baixado com caminho
   absoluto ou `../` é recusado antes de extrair.
9. **Sem rede no uso** — o gavt não envia nada pra lugar nenhum. A única
   rede é o download no `install.sh`, no `gavt update` (só https, do repo
   oficial; pacote com caminho absoluto/`../`/link é recusado, troca só
   no final com a antiga intacta se falhar) e o `npm install` das
   dependências (Ink/React), com `--ignore-scripts`.
10. **Antivírus só reporta** — `src/virus.js` e `src/antivirus.js` não têm
    código de exclusão nem de rede. O ClamAV (open source, se instalado)
    roda via `execFile` sem shell e **sem `--remove`**; a idade das
    assinaturas é conferida e o gavt avisa pra rodar `sudo freshclam`.
    A análise linha a linha só lê texto de script/código (até 2 MB,
    binário é pulado), com regras + allowlist + score explicáveis
    (`gavt virus --regras`). Symlink nunca é seguido, segredos (`.env`,
    chaves) nem são abertos e o relatório oculta trecho longo que
    pareça token.

## Limites honestos

- Apagar é **definitivo** (não vai pra lixeira — limpar a lixeira é uma das
  categorias). O dry-run + confirmação por categoria é a rede de segurança.
- Cache de app em uso pode ser recriado pelo app; fechar o app antes ajuda.
- `node_modules` apagado precisa de `npm install` pra voltar.
- Imagem "grande" é só um critério de tamanho — confira a lista no dry-run
  antes de confirmar a categoria.
- Windows ainda não é suportado.
- Heurística linha a linha pode acusar código legítimo (allowlist reduz,
  não elimina) e pode não pegar vírus bem escondido. Score é sinal pra
  conferir a origem, não sentença — por isso nada é apagado.

## Achados

| ID | Descrição | Status |
|---|---|---|
| GAVT-2026-001 | Raiz `/` na lista protegida marcava tudo como protegido (nada limpava) | Corrigido + teste |
| GAVT-2026-002 | Symlink no cache poderia apagar alvo protegido | Bloqueado por desenho + teste |
| GAVT-2026-003 | Plano adulterado poderia apagar Documentos | Revalidação na execução + teste |
| GAVT-2026-004 | Plano forjado com categoria `temp` furava a lista protegida na execução | Corrigido: temp só dentro do tmpDir e nunca protegido + regressão |
| GAVT-2026-005 | `--uninstall` fazia `rm -rf` no destino sem validar (`GAVT_HOME` perigoso) | Corrigido: destino precisa terminar em `/gavt` e não pode ser `/` nem a home |

Nenhum achado aberto conhecido.

## Precisão do antivírus (falso positivo é bug)

Varredura padrão não entra em cache de pacotes (`~/.bun`, `~/.npm`,
`~/.cargo`, `~/.cache`…). Em pasta de módulos (`node_modules`, `vendor`,
`.venv`, `target`, `Pods`…) o código da dependência não é acusado (sem
análise linha a linha), mas executável disfarçado/dupla extensão lá
dentro continua sendo reportado. Não acusa `.d.ts`
(declaração de tipos não executa) nem bundle minificado como ofuscação, e
cada regra exige contexto de execução real. Regras são próprias (MIT),
versionadas (`RULES_VERSION`), com origem MITRE ATT&CK/CWE/OWASP em
`gavt virus --regras`; atualizar = atualizar o gavt (ClamAV: `freshclam`).
O cache de análise (`~/.cache/gavt/antivirus-cache.json`) guarda só hash,
tamanho, mtime e achados — nenhum conteúdo de arquivo.

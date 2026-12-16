# gavt 🧹

**Limpar o PC sem apagar o que não deve.**

CLI com [Ink](https://github.com/vadimdemedes/ink) (React no terminal) que varre o
computador, mostra um **dry-run** do que pode sair e quanto libera, e só apaga
depois da sua **confirmação por categoria**. Nada sem o seu OK.

```bash
curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh
gavt
```

O instalador também é em Ink: uma tela interativa mostra cada passo
(conferir o Node, limpar a versão antiga, criar o comando, ajustar o PATH
e testar) com progresso, antes de fazer qualquer coisa. Atualizar pelo mesmo
comando troca a versão antiga pela nova sem tocar nos seus arquivos nem na
sua config — e se algo falhar, ele diz o que foi e como corrigir. Sem admin.

## O que ele limpa

| Categoria | O quê |
|---|---|
| Cache | cache de apps e navegadores (`~/.cache`) |
| Temporários | arquivos temporários **seus** com +1 dia |
| Lixeira | o que já está na lixeira |
| Logs | logs antigos de apps (+7 dias) |
| Downloads antigos | arquivos parados em Downloads há +30 dias |
| Imagens | imagens +5 MB e duplicadas idênticas (sempre mantém 1 cópia) |
| node_modules | dependências paradas há +30 dias (`npm install` recria) |

## O que ele NUNCA apaga

- Sistema: `/etc`, `/usr`, `/bin`, `/boot`, `/sys`, `/proc`…
- Seus arquivos: **Documentos, Desktop** e a sua pasta home em si
- Config e segredos: `.ssh`, `.gnupg`, `.config`, `.aws`, chaves `.pem`/`.key`, `.env`, credentials
- **Symlinks** — nunca segue, nunca apaga
- Temporários de outros usuários
- Qualquer coisa fora do plano que você viu no dry-run

E mesmo que um plano seja adulterado, cada caminho é **revalidado na hora de
apagar**: protegido ou symlink = pulado, com o motivo na tela.

## Uso

```bash
gavt                 # menu interativo (Ink)
gavt scan            # varre e mostra o dry-run — não apaga nada
gavt clean           # dry-run + confirmação por categoria no terminal
gavt clean --yes     # apaga o plano (OK explícito, pra script)
gavt clean cache --yes   # só uma categoria
gavt virus           # antivírus: ClamAV + heurísticas + linha a linha — só reporta
gavt virus <caminho> # analisa um arquivo/pasta específico
gavt virus --regras  # lista as regras e a allowlist
gavt install         # instalador interativo (Ink)
gavt update          # atualiza pra versão nova do repo (dados intactos)
gavt update --check  # só confere se tem versão nova
gavt --help
```

No menu: ↑↓ navega, Espaço marca/desmarca categoria, Enter continua, e cada
categoria pede um `[s]`/`[n]` separado antes de apagar. Definitivo — por isso
o dry-run vem primeiro, sempre.

## Antivírus 🛡️

`gavt virus` (ou pelo menu) varre suas pastas com três olhares, sem rede e
**sem apagar nada, nunca** — só reporta com linha, motivo e severidade:

1. **Disfarce** — conteúdo executável (ELF/PE/Mach-O) fingindo ser
   `.jpg`/`.pdf`, dupla extensão (`documento.pdf.exe`), script em
   Downloads/Desktop, oculto executável, autostart suspeito.
2. **ClamAV** — o antivírus open source, se instalado
   (`sudo apt install clamav`), entra na varredura sem `--remove`.
   Assinatura velha não pega vírus novo: o gavt confere a idade do banco
   e avisa pra atualizar com `sudo freshclam`.
3. **Cada linha do código** — scripts/código são lidos linha a linha
   atrás de padrão perigoso: `eval`, baixar+e executar, reverse shell,
   roubo de credencial, envio pra fora, base64 gigante/ofuscação,
   persistência, desligar a defesa, minerador, destruição.

Nem todo padrão perigoso é vírus: uma **allowlist** reconhece o que é
preciso/legítimo (comentário, imagem embutida, `execFile` com argumentos,
`crontab -l`, instalador de origem conhecida, teste/documentação) e não
transforma isso em acusação. Cada arquivo recebe um **score 0–100**
(70+ provável malicioso · 40+ suspeito · 15+ atenção), com bônus quando
padrões se combinam (baixar+executar, roubar+enviar, esconder+executar).
Veja tudo com `gavt virus --regras`.

**Precisão e velocidade:** a varredura padrão olha Downloads, Desktop,
Documentos, Imagens e só o topo da home — não a home inteira. Cache de
pacotes (`~/.bun`, `~/.npm`, `~/.cargo`…) é pulado. Pasta de módulos do
projeto (`node_modules`, `vendor`, `.venv`, `target`, `Pods`…) não tem o
código da dependência acusado — mas executável disfarçado lá dentro
(foto.jpg que é programa, dupla extensão) continua caindo. Arquivo `.d.ts` só declara tipos e nunca é acusado; bundle
minificado (`dist/`, `*.min.js`) não vira "ofuscação"; regra exige contexto
de execução real (`type CookieSameSite` não é roubo de cookie,
`encryptedFields` não é ransomware). Achados vêm em **resumo agrupado**
(`--tudo` lista todos), a leitura é em paralelo e um **cache de hash**
(`~/.cache/gavt/`) evita reler arquivo que não mudou.

**Regras:** próprias do gavt (MIT), versão em `gavt virus --regras`, cada uma
com a origem documentada (técnica MITRE ATT&CK / CWE / OWASP que ela
detecta) — sem copiar assinatura de ninguém. Atualizar regra = atualizar o
gavt; assinatura do ClamAV = `sudo freshclam`.

Symlink nunca é seguido, segredos (`.env`, chaves) nem são abertos e o
relatório oculta trecho que pareça token. Sai com código `2` quando acha
algo, `0` quando limpo. Heurística não é sentença: achado é sinal pra
conferir a origem — e score baixo não é garantia absoluta.

## Desinstalar

```bash
curl -fsSL https://raw.githubusercontent.com/bielbal/gavt/main/install.sh | sh -s -- --uninstall
```

Remove só o gavt. Seus arquivos não são tocados.

## Desenvolvimento

```bash
npm install
npm test        # testes com HOME falso — nenhum arquivo real é tocado
npm start       # menu Ink
npm run install-ui
```

Estrutura: `src/core.js` (varredura/limpeza seguras, sem UI),
`src/virus.js` (varredura + ClamAV), `src/antivirus.js` (análise linha a linha, regras + allowlist + score),
`src/app.js` (menu Ink), `src/installer.js` (instalador Ink),
`bin/gavt.js` (CLI), `install.sh` (1 comando).
Arquitetura desenhada em [ARQUITETURA.md](ARQUITETURA.md).

Requer Node 18+. Linux e macOS; Windows ainda não.

## Licença

MIT

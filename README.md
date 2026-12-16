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
(criar o comando, ajustar o PATH) antes de fazer qualquer coisa. Sem admin.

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
gavt virus           # busca vírus (ClamAV + heurísticas) — só reporta, nunca apaga
gavt install         # instalador interativo (Ink)
gavt --help
```

No menu: ↑↓ navega, Espaço marca/desmarca categoria, Enter continua, e cada
categoria pede um `[s]`/`[n]` separado antes de apagar. Definitivo — por isso
o dry-run vem primeiro, sempre.

## Buscador de vírus 🛡️

`gavt virus` (ou pelo menu) faz varredura profunda das suas pastas com duas
camadas open source, sem rede e **sem apagar nada, nunca** — só reporta com
severidade e motivo, e quem decide é você:

1. **ClamAV** — se o antivírus open source estiver instalado
   (`sudo apt install clamav`), ele entra na varredura (sem `--remove`).
2. **Heurísticas próprias** — executável disfarçado (conteúdo ELF/PE/Mach-O
   fingindo ser `.jpg`/`.pdf`…), dupla extensão (`documento.pdf.exe`),
   script em Downloads/Desktop, arquivo oculto executável e autostart
   suspeito (programa que inicia sozinho apontando pra `/tmp`/Downloads/oculto).

Symlink nunca é seguido e segredos (`.env`, chaves) nem são abertos.
Sai com código `2` quando acha algo (útil em script), `0` quando limpo.
Heurística não é antivírus completo: achado é sinal pra conferir a origem,
não sentença — e arquivo limpo aqui não é garantia absoluta.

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
`src/virus.js` (buscador de vírus: ClamAV + heurísticas, só reporta),
`src/app.js` (menu Ink), `src/installer.js` (instalador Ink),
`bin/gavt.js` (CLI), `install.sh` (1 comando).
Arquitetura desenhada em [ARQUITETURA.md](ARQUITETURA.md).

Requer Node 18+. Linux e macOS; Windows ainda não.

## Licença

MIT

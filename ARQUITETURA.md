# Arquitetura do gavt

> Documento de desenho — **aguardando aprovação do garb** antes de subir pro GitHub.
> Versão desenhada: 0.2.0 (limpeza segura + buscador de vírus).

## Ideia central

O gavt é um programa que apaga arquivos e procura vírus. As duas coisas são
perigosas se feitas no automático, então a arquitetura separa **olhar** de
**agir** em módulos diferentes:

- Quem **olha** (`scan`, `scanVirus`) não tem código de exclusão.
- Quem **apaga** (`execute`) só apaga o que estava no plano que o usuário
  viu, revalidando cada caminho na hora, e só com OK explícito.
- O buscador de vírus **nunca apaga**: só reporta e pergunta. Quem decide é
  o usuário.

## Diagrama

```mermaid
flowchart TB
    usuario([Usuário])

    subgraph entrada["Entrada"]
        cli["bin/gavt.js<br/>CLI: scan · clean · virus · install"]
        menu["src/app.js<br/>menu Ink"]
        instalador["src/installer.js<br/>instalador Ink"]
    end

    subgraph nucleo["Núcleo sem UI (só lê / só age com OK)"]
        core["src/core.js<br/>scan() monta o plano (dry-run)<br/>execute() apaga com confirm + revalidação"]
        virus["src/virus.js<br/>scanVirus() só reporta<br/>NÃO tem código de exclusão"]
    end

    subgraph camadas["Buscador de vírus — 2 camadas open source"]
        clamav["ClamAV (se instalado)<br/>execFile sem shell, sem --remove"]
        heur["Heurísticas próprias<br/>magic bytes · dupla extensão<br/>script em Downloads · oculto executável<br/>autostart suspeito"]
    end

    disco[("Disco do usuário<br/>home · Downloads · cache · /tmp")]
    protegido["Lista protegida<br/>sistema · Documentos · Desktop<br/>.ssh · .config · chaves · .env<br/>symlink nunca é seguido"]

    usuario --> cli
    usuario --> menu
    cli --> core
    cli --> virus
    menu --> core
    menu --> virus
    instalador --> cli

    core -- "lê (dry-run)" --> disco
    core -- "apaga só com OK<br/>e revalida cada caminho" --> disco
    virus --> clamav
    virus --> heur
    clamav -- "lê" --> disco
    heur -- "lê 512 bytes + metadados" --> disco
    protegido -. "barreira em scan,<br/>execute e virus" .-> core
    protegido -.-> virus
```

## Módulos

| Módulo | Papel | Pode apagar? |
|---|---|---|
| `bin/gavt.js` | CLI fina: interpreta comando/flags, imprime resultado | Não (delega) |
| `src/app.js` | Menu Ink: varrer, limpar por categoria, buscar vírus | Não (delega) |
| `src/installer.js` | Tela Ink de instalação (comando + PATH, sem admin) | Não |
| `src/core.js` | `scan()` monta plano; `execute()` apaga com `confirm` + revalidação | **Sim, só aqui** |
| `src/virus.js` | `scanVirus()`: ClamAV + heurísticas, relatório com severidade | **Nunca** |
| `install.sh` | Instalador de 1 comando (baixa, `npm install --ignore-scripts`, abre a tela Ink) | Só no `--uninstall`, com destino validado |

## Fluxos

### Limpar (dry-run → confirmação → execução)

1. `scan()` varre as raízes de cada categoria e monta o **plano**
   (itens, tamanhos, motivos). Não apaga nada — por construção.
2. O usuário vê o dry-run e confirma **por categoria** (`[s]`/`[n]` no
   menu, ou `--yes` explícito em script; sem terminal e sem `--yes`,
   só mostra o plano).
3. `execute(plan, { confirm: true, categories })` revalida **cada caminho**
   na hora: symlink, protegido ou `temp` fora da pasta temporária = pulado
   com motivo. Plano adulterado não fura a lista protegida.

### Buscar vírus (só reporta)

1. **Heurísticas** varrem Downloads, Desktop, Documentos, Imagens e o topo
   da home (profundidade e nº de arquivos limitados), lendo só os primeiros
   512 bytes de cada arquivo pra checar magic bytes (ELF/PE/Mach-O/shebang)
   contra a extensão, além de dupla extensão, script em pasta de usuário,
   oculto executável e autostart (`.config/autostart`, systemd do usuário)
   apontando pra `/tmp`, Downloads, cache ou arquivo oculto.
2. **ClamAV**, se instalado, roda em paralelo conceitual como segunda
   camada: `clamscan --infected --no-summary --recursive` via `execFile`
   (sem shell, sem `--remove`, com timeout). Ausente = degrada com graça e
   avisa como instalar.
3. O relatório sai com severidade (`alta`/`media`), motivo em português e
   origem (`clamav`/`heuristica`). CLI sai com código `2` se achou algo,
   `0` se limpo. **Nada é apagado, movido ou quarentenado** — a decisão é
   do usuário.

## Decisões e porquês

- **Node + Ink, sem build** — JavaScript puro (ESM), React no terminal só
  pra UI; núcleo (`core.js`, `virus.js`) sem UI e testável com HOME falso.
- **Open source nas duas camadas do antivírus** — ClamAV é o motor
  consagrado; as heurísticas cobrem o que assinatura não pega (disfarce,
  autostart) e funcionam sem nada instalado. Sem rede, sem nuvem, sem
  enviar arquivo pra lugar nenhum.
- **Heurística não é sentença** — achado é sinal pra conferir a origem.
  Por isso o buscador não apaga: falso positivo apagando arquivo do usuário
  seria pior que o vírus.
- **Segredos nem são abertos** — `.env`, chaves e credentials são pulados
  na varredura de vírus e protegidos na limpeza.
- **Limites honestos** — não é antivírus residente (não monitora em tempo
  real), não descompacta arquivo protegido por senha, Windows ainda não é
  suportado, e apagar na limpeza é definitivo (o dry-run é a rede).

## Segurança (resumo; detalhe em SECURITY.md)

- Dry-run por construção; nada sem OK explícito; confirmação por categoria.
- Lista protegida revalidada na execução (plano forjado, inclusive com
  categoria `temp`, é recusado — GAVT-2026-004).
- Symlink nunca é seguido nem apagado, em nenhum módulo.
- Instalador sem admin; `--uninstall` só apaga destino validado
  (termina em `/gavt`, nunca `/` nem a home — GAVT-2026-005).
- Sem rede no uso; única rede é download + `npm install --ignore-scripts`
  na instalação.

## Testes

`npm test` (13 testes, HOME falso — nenhum arquivo real é tocado):
dry-run não apaga, protegido fora do plano, execute sem confirm não apaga,
só categorias aprovadas saem, symlink intacto, plano adulterado recusado,
instalador em HOME temporário, heurísticas (disfarce/dupla extensão/script/
oculto/autostart + negativos), ClamAV via runner mock (parseia `FOUND`,
nunca `--remove`), ClamAV ausente degrada, regressão do `temp` forjado.

## Pra aprovar / decidir amanhã

1. Arquitetura como desenhada acima está aprovada pra subir (0.2.0)?
2. Quarentena opcional no futuro (mover achado pra pasta isolada com OK),
   ou manter "nunca mexe, só reporta" pra sempre?
3. Windows entra no roadmap ou fica Linux/macOS?

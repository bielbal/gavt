# Arquitetura do gavt — em texto simples

Este documento explica, sem palavra difícil, como o gavt é montado por
dentro, o que cada parte faz, por que dá pra confiar e onde estão os
limites. Se você entender este texto, entendeu o programa inteiro.

Versão descrita: **0.3.0** (limpeza segura + antivírus linha a linha).

---

## 1. A ideia em uma frase

O gavt faz duas coisas perigosas — **apagar arquivos** e **procurar
vírus** — de um jeito em que **ele nunca decide sozinho**: ele olha,
mostra o que achou, explica o motivo, e só age com o seu OK. O
antivírus nem isso: ele só reporta, nunca apaga.

Tudo no desenho existe pra garantir essa frase.

## 2. As camadas (como um prédio)

Imagine um prédio de 4 andares. Cada andar só fala com o de baixo.

```
┌─────────────────────────────────────────────────────────┐
│  ANDAR 4 — VOCÊ                                         │
│  Você digita um comando ou usa o menu. Você decide.     │
├─────────────────────────────────────────────────────────┤
│  ANDAR 3 — AS TELAS (só mostram, não fazem)             │
│  bin/gavt.js .... a linha de comando (gavt scan etc.)   │
│  src/app.js ..... o menu bonito no terminal (Ink)       │
│  src/installer.js a tela de instalação (Ink)            │
├─────────────────────────────────────────────────────────┤
│  ANDAR 2 — O CÉREBRO (pensa, mas quase nunca age)       │
│  src/core.js ...... limpeza: monta o plano e, com OK,   │
│                     apaga conferindo de novo            │
│  src/virus.js ..... varredura: pastas, disfarces,       │
│                     autostart, ClamAV                   │
│  src/antivirus.js . lê cada linha de script/código e    │
│                     dá uma nota de perigo (score)       │
├─────────────────────────────────────────────────────────┤
│  ANDAR 1 — O SEU COMPUTADOR                             │
│  Seus arquivos, suas pastas, o ClamAV (se instalado).   │
│  O gavt só encosta aqui do jeito que o andar 2 manda.   │
└─────────────────────────────────────────────────────────┘
```

Regra de ouro das camadas: **tela não apaga, cérebro de vírus não
apaga, e o único lugar do programa inteiro que apaga arquivo é uma
função só** (`execute`, no `core.js`), que exige o seu OK e confere
cada caminho de novo antes de apagar.

## 3. O que cada parte faz

### As telas (andar 3)

| Parte | O que faz | O que ela NUNCA faz |
|---|---|---|
| `bin/gavt.js` | Entende o comando que você digitou e imprime o resultado | Apagar ou decidir por você |
| `src/app.js` | Menu no terminal: navegar, marcar categoria, confirmar | Apagar sem você confirmar categoria por categoria |
| `src/installer.js` | Tela de instalação com passos e progresso | Pedir senha de administrador |
| `install.sh` | Instalador de 1 comando; também desinstala | Apagar pasta que não seja a do próprio gavt |

### O cérebro (andar 2)

| Parte | O que faz | Pode apagar? |
|---|---|---|
| `src/core.js` → `scan()` | Varre e monta o **plano** (dry-run): o que pode sair, quanto libera, por quê | Não. Ele nem sabe apagar |
| `src/core.js` → `execute()` | Apaga **só o que estava no plano**, só com OK, conferindo cada caminho na hora | **Sim — é o único lugar** |
| `src/virus.js` | Varre suas pastas atrás de disfarce e chama o ClamAV | **Nunca** |
| `src/antivirus.js` | Lê cada linha de script/código e procura padrão perigoso | **Nunca** |

## 4. Fluxo da limpeza (passo a passo)

```
você pede  →  scan() monta o plano  →  você VÊ o plano (dry-run)
                                              │
                        você confirma categoria por categoria
                                              │
                        execute() confere CADA caminho de novo
                                              │
                        apaga só o aprovado · pula o resto com motivo
```

1. **Olhar**: o gavt varre cache, temporários seus, lixeira, logs,
   downloads antigos, imagens grandes/duplicadas e `node_modules`
   parados. Ele só anota. Nada some.
2. **Mostrar**: você vê a lista e quanto espaço libera. Isso é o
   dry-run — a prévia obrigatória.
3. **Confirmar**: cada categoria pede um `[s]`/`[n]` separado. Em
   script, `--yes` é o OK escrito. Sem terminal e sem `--yes`, ele
   só mostra o plano e para.
4. **Conferir de novo e apagar**: na hora de apagar, cada caminho é
   revalidado. Se algo mudou ou o plano foi adulterado, aquele item é
   **pulado** e o motivo aparece na tela.

### O que nunca entra no plano

- Sistema: `/etc`, `/usr`, `/bin`, `/boot` e companhia.
- Seus arquivos: **Documentos, Desktop** e a sua pasta home em si.
- Config e segredos: `.ssh`, `.gnupg`, `.config`, `.aws`, chaves,
  `.env`, credentials.
- **Symlinks** (atalhos): nunca segue, nunca apaga. Um atalho dentro
  do cache apontando pra Documentos não apaga seus documentos.
- Temporários de outros usuários.

## 5. Fluxo do antivírus (três olhares, nenhum apaga)

O antivírus olha de três jeitos diferentes, porque vírus se esconde
de três jeitos diferentes:

### Olhar 1 — O disfarce (`src/virus.js`, heurísticas)

Compara o **nome** do arquivo com o **conteúdo real** dele (os
primeiros bytes, chamados magic bytes):

- Arquivo chamado `foto.jpg` mas com conteúdo de programa → disfarce.
- `documento.pdf.exe` (dupla extensão) → disfarce clássico.
- Script solto em Downloads/Desktop → confira a origem.
- Arquivo oculto que é executável → suspeito.
- Programa que inicia sozinho ao logar apontando pra pasta temporária
  ou Downloads (autostart suspeito) → suspeito.

### Olhar 2 — A assinatura conhecida (ClamAV)

O ClamAV é um antivírus open source de verdade, com um banco enorme
de vírus conhecidos. Se ele estiver instalado, o gavt chama ele (sem
shell, sem a opção de apagar) e traz o resultado. Se não estiver, o
gavt avisa como instalar e segue com os outros olhares.

Assinatura velha não reconhece vírus novo, então o gavt também
confere a **idade do banco** e avisa: *"assinaturas com X dias —
atualize: `sudo freshclam`"*.

### Olhar 3 — Cada linha do código (`src/antivirus.js`)

Script e código são texto. O gavt lê **linha por linha** procurando
padrões que vírus usa:

| Padrão | Em português claro |
|---|---|
| `eval`, código dinâmico | Executar texto escondido como se fosse programa |
| Baixar e executar direto | Pegar código da internet e rodar sem você ver |
| Reverse shell | Abrir controle remoto do seu PC pra outra pessoa |
| Ler chave/senha/token | Roubo de conta |
| Enviar arquivo pra fora | Vazamento do que foi roubado |
| Base64 gigante, texto escapado | Código escondido pra você não ler |
| Se instalar pra voltar sozinho | Sobreviver ao reinício do PC |
| Desligar antivírus/firewall | Tirar a defesa antes de agir |
| Minerador | Usar seu PC pra minerar moeda pros outros |
| Destruição/ransomware | Apagar tudo ou travar seus arquivos por resgate |

Cada achado vem com **arquivo, número da linha, motivo em português e
severidade**. O trecho mostrado é cortado e segredo longo é ocultado —
o relatório nunca vaza um token seu.

### Como ele decide: pontos, allowlist e score

Nem todo padrão perigoso é vírus. Um instalador legítimo também baixa
e executa. Por isso a decisão tem três partes:

1. **Pontos**: cada padrão vale pontos conforme o perigo (reverse
   shell vale muito; linha gigante vale pouco).
2. **Allowlist** (a lista do que é preciso/legítimo): comentário não
   executa; imagem embutida em base64 é normal; rodar programa com
   lista de argumentos é o jeito seguro; listar o agendamento
   (`crontab -l`) só olha. O que está na allowlist **não vira
   acusação** ou perde força. Padrão em arquivo de teste/documentação
   também perde força — exemplo não é ataque.
3. **Combinação**: sozinho, um padrão pode ser inocente. Juntos, eles
   contam uma história: *baixar + executar*, *roubar + enviar*,
   *esconder + executar*, *persistir + baixar* ganham pontos extras.

No fim, cada arquivo recebe um **score de 0 a 100**:

| Score | Leitura |
|---|---|
| 70–100 | **Provável malicioso** — não execute |
| 40–69 | **Suspeito** — confira a origem antes de qualquer coisa |
| 15–39 | **Atenção** — padrões que merecem leitura |
| 0–14 | Baixo risco pelos padrões conhecidos |

Você pode ver todas as regras e a allowlist com `gavt virus --regras`,
e analisar um arquivo ou pasta específico com `gavt virus <caminho>`.

## 6. Por que dá pra confiar

Não é porque o gavt "promete". É porque o desenho torna o erro
difícil:

1. **Separação física**: quem olha não tem código de apagar. Não é
   uma opção desligada — a função simplesmente não existe naquele
   módulo. O antivírus inteiro não sabe apagar.
2. **Um único lugar apaga**: se um dia houver um bug de exclusão, ele
   só pode estar num lugar conhecido, pequeno e testado.
3. **Prévia obrigatória**: você sempre vê o plano antes. Nada some de
   surpresa.
4. **Conferência dupla**: o caminho é checado ao montar o plano **e**
   de novo ao apagar. Plano adulterado apontando pra Documentos é
   recusado (tem teste disso, inclusive com plano forjado).
5. **Segredo nem é aberto**: `.env`, chaves e credentials são pulados
   na varredura. O relatório oculta trecho longo que pareça token.
6. **Sem rede escondida**: no uso, o gavt não envia nada pra lugar
   nenhum. Seus arquivos não saem do seu PC.
7. **Sem shell no ClamAV**: ele é chamado com argumentos separados,
   nunca montando comando em texto — nome de arquivo malicioso não
   vira comando.
8. **Testes com PC de mentira**: a suíte roda num HOME falso. Dry-run
   não apaga, protegido não sai, symlink fica intacto, plano forjado
   é recusado, script malicioso de mentira é detectado linha a linha
   e código legítimo não é acusado.
9. **Código aberto e pequeno**: dá pra ler tudo. Sem caixa-preta.

## 7. Limites honestos (o que ele NÃO é)

- **Não é antivírus residente**: ele não fica vigiando em tempo real.
  Ele varre quando você pede.
- **Heurística não é sentença**: padrão perigoso pode ser código
  legítimo (por isso ele reporta e você decide), e vírus muito novo
  ou bem escondido pode passar. Score baixo não é garantia absoluta.
- **Não abre arquivo protegido por senha** nem todo formato compactado.
- **Apagar na limpeza é definitivo**: não vai pra lixeira. O dry-run
  com confirmação é a rede de segurança — leia o plano.
- **Windows ainda não** é suportado. Linux e macOS, sim.
- **ClamAV depende de atualização**: sem `freshclam`, ele reconhece
  só vírus antigo. O gavt avisa, mas quem atualiza é você.

## 8. Resumo de bolso

```
Limpar:   olhar → mostrar → você confirma → conferir de novo → apagar
Vírus:    olhar de 3 jeitos → pontuar → reportar com linha e motivo
          → você decide. Ele nunca apaga.
Confiança: quem olha não apaga · um lugar só apaga · prévia sempre
           · conferência dupla · segredo intocado · sem rede escondida
```

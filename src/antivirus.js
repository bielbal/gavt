// gavt antivírus — analisa CADA LINHA de scripts/código. Só reporta, NUNCA apaga.
//
// Como ele decide o que pode ser vírus:
// 1. REGRAS: cada linha é testada contra padrões perigosos conhecidos
//    (eval, download+execução, reverse shell, roubo de credencial,
//    ofuscação, persistência, minerador, destruição...). Cada regra tem
//    pontos: quanto mais perigoso o padrão, mais pontos.
// 2. ALLOWLIST (o que é preciso/legítimo): comentário, teste, imagem em
//    base64, execFile com argumentos, fetch de leitura, crontab -l etc.
//    são reconhecidos e NÃO viram acusação (ou perdem força).
// 3. SCORE do arquivo: soma dos pontos + bônus de combinação perigosa
//    (baixar+executar, roubar+enviar, ofuscar+eval). Score alto =
//    provável malicioso; médio = suspeito; baixo = só atenção.
//
// Este módulo não tem código de exclusão nem de rede. Trechos reportados
// são cortados e segredos longos são ocultados — o relatório não vaza token.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// Versão das regras: sobe a cada mudança de regra/allowlist. As regras são
// próprias do gavt (MIT), inspiradas em referências abertas — MITRE ATT&CK,
// CWE e guias OWASP — sem copiar assinaturas de ninguém. Atualizar = atualizar
// o gavt (regras vêm no pacote); assinaturas do ClamAV atualizam via freshclam.
export const RULES_VERSION = '2026.12.16';

export const CODE_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts',
  '.ps1', '.bat', '.cmd', '.vbs', '.rb', '.pl', '.php', '.lua', '.desktop', '.service']);

// Cada regra: id, categoria, pontos, título, motivo (por que é perigoso), padrão.
export const RULES = [
  // --- execução de código dinâmico ---
  { id: 'eval', categoria: 'execucao', pontos: 18, titulo: 'eval / código dinâmico',
    motivo: 'executa texto como código — porta clássica pra código escondido',
    padrao: /\b(eval|exec)\s*\(|\bnew\s+Function\s*\(|Invoke-Expression|\biex\b/i },
  { id: 'exec-shell', categoria: 'execucao', pontos: 14, titulo: 'comando de shell montado',
    motivo: 'roda comando do sistema; se vier de fora, é invasão',
    padrao: /\b(os\.system|subprocess\.[a-z]+\([^)]*shell\s*=\s*True|child_process\.exec\s*\(|execSync\s*\(\s*[`'"][^`'"]*\$\{|popen\s*\()/i },
  { id: 'powershell-enc', categoria: 'execucao', pontos: 25, titulo: 'PowerShell codificado',
    motivo: 'comando escondido em base64 (-enc) é assinatura de malware',
    padrao: /powershell(\.exe)?\s+[^|]*-(enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}/i },

  // --- download + execução ---
  { id: 'download-exec', categoria: 'download', pontos: 35, titulo: 'baixa e executa direto',
    motivo: 'baixa código da internet e roda sem você ver — o padrão nº 1 de infecção',
    padrao: /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|node|perl|ruby)\b|DownloadString\s*\([^)]*\)\s*\)?\s*(\||;|&&)?\s*(iex|Invoke-Expression)|certutil\s+.*-urlcache|bitsadmin\s+.*\/transfer/i },
  { id: 'download-arquivo', categoria: 'download', pontos: 10, titulo: 'baixa arquivo executável',
    motivo: 'download de executável/script merece conferência de origem',
    padrao: /\b(curl|wget)\b[^|]*\.(sh|exe|ps1|bat|py|js|bin|elf|scr)\b|Invoke-WebRequest[^|]*\.(exe|ps1|bat|scr)/i },

  // --- reverse shell / controle remoto ---
  { id: 'reverse-shell', categoria: 'remoto', pontos: 40, titulo: 'reverse shell',
    motivo: 'abre uma porta de controle remoto pra outra pessoa comandar seu PC',
    padrao: /\/dev\/tcp\/|\bnc(\.exe)?\s+[^|]*-e\s|\bbash\s+-i\s*>&|mkfifo\s+[^|]*\|\s*nc\b|socket\.connect\s*\([^)]*\)[^#]*\b(dup2|pty\.spawn|subprocess)/i },
  { id: 'socket-exec', categoria: 'remoto', pontos: 30, titulo: 'rede ligada a comando',
    motivo: 'recebe ordem pela rede e executa — controle remoto escondido',
    padrao: /(socket|net\.connect|createConnection)[\s\S]{0,0}.*\b(exec|spawn|system|popen)\s*\(/i },

  // --- roubo de credencial / exfiltração ---
  { id: 'credencial', categoria: 'roubo', pontos: 30, titulo: 'lê credencial/chave',
    motivo: 'lê chave privada, senha ou token — material de roubo de conta',
    // Exige leitura de verdade (cat/readFile/open/cp/type-comando) de um
    // arquivo sensível de verdade. "type CookieSameSite" (declaração TS)
    // NÃO é leitura de cookie — falso positivo real corrigido.
    padrao: /(?:\bcat\s+|\breadFile(?:Sync)?\s*\(|\bopen\s*\(|\bGet-Content\s+|\bcp\s+|\bcopy\s+|(?:^|[;&|]\s*)type\s+)[^|;\n]*(?:id_rsa(?!\.pub)|id_ed25519(?!\.pub)|id_ecdsa(?!\.pub)|\.aws[/\\]credentials|(?:^|[/\\'"\s])\.env(?:\.[a-z]+)?(?=['"\s]|$)|Login Data|[/\\]Cookies(?=['"\s]|$)|\/etc\/shadow|key4\.db|logins\.json|wallet\.dat)/i },
  { id: 'roubo-ferramenta', categoria: 'roubo', pontos: 40, titulo: 'ferramenta de roubo conhecida',
    motivo: 'nome de ferramenta usada pra roubar senha da memória/sistema',
    padrao: /\b(mimikatz|sekurlsa|lsass|procdump|gsecdump|pwdump)\b/i },
  { id: 'exfiltracao', categoria: 'roubo', pontos: 28, titulo: 'envia arquivo pra fora',
    motivo: 'manda arquivo/dado pra servidor externo — possível vazamento roubado',
    padrao: /\bcurl\b[^|]*(-d\s*@|--data-binary\s*@|-F\s+[^=]*=@|upload-file)|discord\.com\/api\/webhooks|api\.telegram\.org\/bot/i },
  { id: 'ip-cru', categoria: 'remoto', pontos: 12, titulo: 'conexão pra IP cru',
    motivo: 'fala com endereço numérico sem nome — comum em servidor de comando de malware',
    padrao: /https?:\/\/(?!127\.0\.0\.1|192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ },

  // --- ofuscação ---
  { id: 'base64-gigante', categoria: 'ofuscacao', pontos: 16, titulo: 'base64 gigante',
    motivo: 'bloco enorme codificado esconde o que o código realmente faz',
    padrao: /[A-Za-z0-9+/]{240,}={0,2}/ },
  { id: 'decode-exec', categoria: 'ofuscacao', pontos: 30, titulo: 'decodifica e executa',
    motivo: 'desembala código escondido e roda na hora',
    padrao: /(eval|exec|Function|iex)\s*\([^)]*(atob|b64decode|FromBase64String|Buffer\.from[^)]*base64)|(atob|base64\s+-d|b64decode|FromBase64String)[^|]*(\||;|&&)\s*(eval|exec|sh|bash|iex|Function)/i },
  { id: 'ofuscacao-escapes', categoria: 'ofuscacao', pontos: 14, titulo: 'texto todo escapado',
    motivo: 'cadeia de códigos \\x/\\u/chr() esconde palavras do código',
    padrao: /(\\x[0-9a-fA-F]{2}){8,}|(\\u[0-9a-fA-F]{4}){8,}|(chr\(\d+\)\s*\+?\s*){6,}|(String\.fromCharCode\s*\([\d,\s]{30,}\))/ },
  { id: 'linha-minificada', categoria: 'ofuscacao', pontos: 8, titulo: 'linha gigante minificada',
    motivo: 'linha enorme sem respiro dificulta ler o que faz (comum em código escondido)',
    padrao: /^.{900,}$/ },

  // --- persistência (voltar sozinho) ---
  { id: 'persistencia', categoria: 'persistencia', pontos: 22, titulo: 'se instala pra voltar sozinho',
    motivo: 'agenda/inicia junto com o PC — malware quer sobreviver ao reinício',
    padrao: /\bcrontab\s+(-|<<|<)|systemctl\s+--user\s+enable|schtasks\s+\/create|reg\s+add[^|]*\\Run|launchctl\s+load|>>\s*~?\/?\.(bashrc|zshrc|profile)\b|autostart\/[^|]*\.(desktop|sh)/i },

  // --- destruição / ransomware ---
  { id: 'destruicao', categoria: 'destruicao', pontos: 40, titulo: 'destruição em massa',
    motivo: 'apaga/formata em escala — dano irreversível',
    padrao: /\brm\s+-[a-z]*r[a-z]*f?\s+(\/|~|\$HOME|\/\*|--no-preserve-root)|\bmkfs(\.\w+)?\s|\bdd\s+[^|]*of=\/dev\/|vssadmin\s+delete\s+shadows|format\s+[a-z]:/i },
  { id: 'ransomware', categoria: 'destruicao', pontos: 35, titulo: 'criptografa arquivos / resgate',
    motivo: 'trava seus arquivos pra cobrar resgate',
    // Exige ação sobre arquivos ou nota de resgate. Campo de API tipo
    // "encryptedFieldsMap" / "createEncryptedCollection" (MongoDB) NÃO é
    // ransomware — falso positivo real corrigido.
    padrao: /(?:\bencrypt(?:s|ing)?\b[^|;\n]{0,60}\b(?:files?|documents?|photos?|arquivos?|documentos?|fotos?)\b|\b(?:files?|arquivos?)\b[^|;\n]{0,40}\bencrypt(?:ed|ing)?\b|your files (?:have been|are) encrypted|pague[^|]*bitcoin|ransom(?:ware| note)\b)/i },

  // --- privilégio / desligar defesa ---
  { id: 'desliga-defesa', categoria: 'privilegio', pontos: 28, titulo: 'desliga a defesa',
    motivo: 'desativa antivírus/firewall/proteção antes de agir',
    padrao: /Set-MpPreference\s+-Disable|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+(clamav|firewalld|ufw)|netsh\s+advfirewall\s+set[^|]*off/i },
  { id: 'setuid', categoria: 'privilegio', pontos: 20, titulo: 'ganha poder de administrador',
    motivo: 'chmod +s / dono root escondido abre porta permanente',
    padrao: /chmod\s+[^|]*\+s\b|chmod\s+777\s+\/|chown\s+root[^|]*chmod/i },

  // --- minerador / esconder rastro ---
  { id: 'minerador', categoria: 'minerador', pontos: 30, titulo: 'minerador de cripto',
    motivo: 'usa seu PC pra minerar moeda pra outra pessoa',
    padrao: /\b(xmrig|minerd|cpuminer)\b|stratum\+tcp:\/\//i },
  { id: 'esconde-rastro', categoria: 'ofuscacao', pontos: 16, titulo: 'apaga o próprio rastro',
    motivo: 'limpa histórico/logs pra você não perceber',
    padrao: /history\s+-c|unset\s+HISTFILE|HISTSIZE=0|shred\s+[^|]*\.log|>\s*~?\/?\.bash_history/i },
  { id: 'injecao', categoria: 'remoto', pontos: 26, titulo: 'injeção em outro programa',
    motivo: 'se enfia dentro de outro processo pra se esconder',
    padrao: /LD_PRELOAD\s*=|ptrace\s*\(|process\s+hollowing|VirtualAllocEx|WriteProcessMemory/i },
];

// Origem de cada regra: técnica pública que ela detecta. Referências abertas
// (MITRE ATT&CK é gratuito; CWE é público) — os padrões são escritos pelo gavt.
const ORIGENS = {
  'eval': 'MITRE ATT&CK T1059.007 (JavaScript) · CWE-95',
  'exec-shell': 'MITRE ATT&CK T1059 (Command and Scripting Interpreter) · CWE-78',
  'powershell-enc': 'MITRE ATT&CK T1059.001 + T1027 (ofuscação)',
  'download-exec': 'MITRE ATT&CK T1105 (Ingress Tool Transfer) + T1204',
  'download-arquivo': 'MITRE ATT&CK T1105 (Ingress Tool Transfer)',
  'reverse-shell': 'MITRE ATT&CK T1059 + T1071 (Application Layer Protocol)',
  'socket-exec': 'MITRE ATT&CK T1071 + T1059',
  'credencial': 'MITRE ATT&CK T1552.004 (Private Keys) + T1005',
  'roubo-ferramenta': 'MITRE ATT&CK T1003.001 (LSASS Memory)',
  'exfiltracao': 'MITRE ATT&CK T1048 / T1567 (Exfiltration Over Web Service)',
  'ip-cru': 'MITRE ATT&CK T1071.001 (Web Protocols)',
  'base64-gigante': 'MITRE ATT&CK T1027 (Obfuscated Files or Information)',
  'decode-exec': 'MITRE ATT&CK T1140 (Deobfuscate/Decode) + T1027',
  'ofuscacao-escapes': 'MITRE ATT&CK T1027 (Obfuscated Files or Information)',
  'linha-minificada': 'MITRE ATT&CK T1027 (sinal fraco — nunca acusa sozinho em bundle)',
  'persistencia': 'MITRE ATT&CK TA0003 (Persistence) · T1053 / T1547',
  'destruicao': 'MITRE ATT&CK T1485 (Data Destruction)',
  'ransomware': 'MITRE ATT&CK T1486 (Data Encrypted for Impact)',
  'desliga-defesa': 'MITRE ATT&CK T1562.001 (Impair Defenses)',
  'setuid': 'MITRE ATT&CK T1548.001 (Setuid and Setgid)',
  'minerador': 'MITRE ATT&CK T1496 (Resource Hijacking)',
  'esconde-rastro': 'MITRE ATT&CK T1070 (Indicator Removal)',
  'injecao': 'MITRE ATT&CK T1055 (Process Injection)',
};
for (const r of RULES) r.origem = ORIGENS[r.id] ?? 'regra própria do gavt';

// ALLOWLIST — padrões legítimos/precisos que o buscador reconhece.
// efeito: 'suprime' (não acusa) ou 'reduz' (pontos pela metade, continua visível).
export const ALLOWLIST = [
  { id: 'comentario', efeito: 'suprime', titulo: 'comentário',
    motivo: 'texto comentado não executa',
    padrao: /^\s*(#|\/\/|\/\*|\*|--|;)/, regras: null },
  { id: 'data-uri', efeito: 'suprime', titulo: 'imagem/fonte embutida',
    motivo: 'base64 de imagem/fonte (data URI) é uso legítimo',
    padrao: /data:(image|font|audio)\/[a-z0-9.+-]+;base64,/i, regras: ['base64-gigante', 'linha-minificada'] },
  { id: 'execfile-args', efeito: 'suprime', titulo: 'execFile com argumentos',
    motivo: 'rodar programa com lista de argumentos, sem shell, é o jeito seguro',
    padrao: /\b(execFile|execFileSync|spawn|spawnSync)\s*\(\s*['"`][^'"`]+['"`]\s*,\s*\[/,
    regras: ['exec-shell'] },
  { id: 'leitura-config', efeito: 'reduz', titulo: 'lê a própria config',
    motivo: 'ler .env/config do próprio projeto é normal — confira se não envia pra fora',
    padrao: /(readFile|open|load_dotenv|dotenv|process\.env)/i, regras: ['credencial'] },
  { id: 'ssh-publico', efeito: 'suprime', titulo: 'arquivo público do SSH',
    motivo: 'config/known_hosts/chave pública não são segredo',
    padrao: /\.ssh\/(config|known_hosts|authorized_keys|id_\w+\.pub)/, regras: ['credencial'] },
  { id: 'cron-leitura', efeito: 'suprime', titulo: 'só lista agendamento',
    motivo: 'crontab -l / systemctl status só olham, não instalam nada',
    padrao: /\bcrontab\s+-l\b|systemctl\s+(--user\s+)?(status|list-)/, regras: ['persistencia'],
    exceto: /crontab\s+-($|\s|;|\))|crontab\s+</ },
  { id: 'instalador-conhecido', efeito: 'reduz', titulo: 'instalador de origem conhecida',
    motivo: 'curl|sh de GitHub oficial é padrão de instalador — ainda assim confira o endereço',
    padrao: /(raw\.githubusercontent\.com|github\.com)\/[\w.-]+\/[\w.-]+\/[^|]*\|\s*(sh|bash)/,
    regras: ['download-exec'] },
  { id: 'teste-ou-doc', efeito: 'reduz', titulo: 'arquivo de teste/documentação',
    motivo: 'padrão perigoso em teste/doc costuma ser exemplo, não ataque',
    padrao: null, regras: null, caminho: /(^|\/)(test|tests|__tests__|fixtures?|docs?|examples?)(\/|$)|\.(md|txt)$/i },
];

const ORIGENS_ALLOW = {
  'comentario': 'semântica da linguagem: comentário não executa',
  'data-uri': 'RFC 2397 (data URI) — uso legítimo comum',
  'execfile-args': 'OWASP: evitar shell, passar argumentos em lista',
  'leitura-config': 'prática comum (12-factor): config via ambiente',
  'ssh-publico': 'OpenSSH: chave pública/config não são segredo',
  'cron-leitura': 'man crontab/systemctl: -l/status são leitura',
  'instalador-conhecido': 'padrão de instalador open source (GitHub) — reduz, não apaga',
  'teste-ou-doc': 'contexto: exemplo em teste/doc não é ataque',
};
for (const a of ALLOWLIST) a.origem = ORIGENS_ALLOW[a.id] ?? 'regra própria do gavt';

const COMBOS = [
  { id: 'combo-baixa-executa', pontos: 30, precisa: ['download'],
    titulo: 'combinação: baixa + executa',
    motivo: 'o arquivo baixa código e também executa — juntos, é infecção clássica',
    tambem: ['execucao'] },
  { id: 'combo-rouba-envia', pontos: 30, precisa: ['roubo'],
    titulo: 'combinação: rouba + envia',
    motivo: 'lê credencial e tem canal de envio — vazamento provável',
    tambem: ['remoto', 'download'] },
  { id: 'combo-esconde-executa', pontos: 25, precisa: ['ofuscacao'],
    titulo: 'combinação: esconde + executa',
    motivo: 'código ofuscado que também executa — quem esconde, deve',
    tambem: ['execucao'] },
  { id: 'combo-persiste-baixa', pontos: 20, precisa: ['persistencia'],
    titulo: 'combinação: persiste + baixa',
    motivo: 'volta sozinho e baixa coisa nova — malware que se atualiza',
    tambem: ['download'] },
];

function severidade(pontos) {
  return pontos >= 25 ? 'alta' : pontos >= 12 ? 'media' : 'baixa';
}

export function veredito(score) {
  if (score >= 70) return { nivel: 'provavel-malicioso', texto: 'provável malicioso — não execute' };
  if (score >= 40) return { nivel: 'suspeito', texto: 'suspeito — confira a origem antes de qualquer coisa' };
  if (score >= 15) return { nivel: 'atencao', texto: 'atenção — padrões que merecem leitura' };
  return { nivel: 'baixo', texto: 'baixo risco pelos padrões conhecidos' };
}

// Trecho seguro pro relatório: curto e sem segredo longo.
export function trechoSeguro(linha) {
  return linha.trim()
    .replace(/[A-Za-z0-9+/=_-]{40,}/g, '…(oculto)…')
    .slice(0, 120);
}

// .d.ts/.d.mts/.d.cts só declaram tipos — nada ali executa. Nunca acusar.
export function isDeclarationFile(p) {
  return /\.d\.(ts|mts|cts)$/i.test(p ?? '');
}

// Bundle/minificado (dist/, *.min.js, *.bundle.*, *.global.js) é código de
// build: linha gigante/base64 ali é normal, não ofuscação maliciosa.
export function isBundlePath(p) {
  return /(^|\/)(dist|build|vendor)(\/|$)|\.min\.[a-z]+$|\.bundle\.[a-z]+$|\.global\.[a-z]+$/i.test(p ?? '');
}
const REGRAS_FRACAS_BUNDLE = new Set(['linha-minificada', 'base64-gigante', 'ofuscacao-escapes']);

// Pastas de módulos/dependências de linguagens: código de terceiros já
// instalado (node_modules, vendor do Go/PHP, .venv do Python, target do
// Rust/Java...). Linha a linha ali só gera falso positivo em massa —
// dependência não é acusada como vírus. Quem ainda olha lá dentro é a
// heurística de disfarce (virus.js): executável fingindo ser foto/documento
// continua caindo, mesmo dentro de módulo.
export const MODULE_DIRS = new Set([
  'node_modules', 'bower_components', // JS
  'vendor', // Go / PHP (Composer) / Ruby
  '.venv', 'venv', 'virtualenv', '.tox', '__pycache__', '.eggs', // Python
  'target', // Rust / Java (Maven)
  'Pods', 'DerivedData', '.build', // iOS / Swift
  '.terraform', '.dart_tool', // Terraform / Dart
  'deps', '_build', // Elixir/Erlang
  '.stack-work', // Haskell
  '.next', '.nuxt', '.svelte-kit', '.angular', // build de framework JS
  'obj', // .NET (saída de build)
]);

export function isModulePath(p) {
  return String(p ?? '').split(/[\\/]/).some((seg) => MODULE_DIRS.has(seg));
}

// Analisa texto linha a linha. Retorna score, veredito, achados e suprimidos.
export function analyzeText(text, { path: filePath = '' } = {}) {
  const linhas = String(text).split('\n');
  if (isDeclarationFile(filePath)) {
    return { path: filePath, score: 0, verdict: veredito(0), findings: [],
      suppressed: [{ path: filePath, line: null, rule: null, allow: 'declaracao-tipos',
        reason: 'arquivo .d.ts só declara tipos — nada executa' }],
      lines: linhas.length, skipped: 'declaração de tipos (.d.ts) não executa' };
  }
  if (isModulePath(filePath)) {
    return { path: filePath, score: 0, verdict: veredito(0), findings: [],
      suppressed: [{ path: filePath, line: null, rule: null, allow: 'pasta-de-modulos',
        reason: 'código de dependência (node_modules/vendor/.venv/target...): não é acusado; disfarce de executável é checado à parte' }],
      lines: linhas.length, skipped: 'pasta de módulos: código de dependência não é acusado' };
  }
  const findings = [];
  const suppressed = [];
  const porRegra = new Map();
  const categorias = new Set(); // só categorias com achado forte (combo preciso)
  const ehTesteDoc = ALLOWLIST.find((a) => a.id === 'teste-ou-doc').caminho.test(filePath);
  const linhasLongas = linhas.filter((l) => l.length > 900).length;
  const ehBundle = isBundlePath(filePath) || linhasLongas >= 3;
  let score = 0;

  linhas.forEach((linha, i) => {
    if (!linha.trim()) return;
    // Linha de declaração de tipo não executa (type/interface/declare).
    if (/^\s*(export\s+)?(declare|type|interface)\b/.test(linha)) return;
    for (const regra of RULES) {
      if (!regra.padrao.test(linha)) continue;
      if (ehBundle && REGRAS_FRACAS_BUNDLE.has(regra.id)) {
        suppressed.push({ path: filePath, line: i + 1, rule: regra.id, allow: 'bundle-minificado',
          reason: 'bundle/minificado: linha gigante e base64 são normais em build' });
        continue;
      }
      // allowlist da linha
      let efeito = null;
      for (const allow of ALLOWLIST) {
        if (!allow.padrao) continue;
        if (allow.regras && !allow.regras.includes(regra.id)) continue;
        if (allow.padrao.test(linha) && !(allow.exceto && allow.exceto.test(linha))) { efeito = allow; break; }
      }
      if (efeito?.efeito === 'suprime') {
        suppressed.push({ path: filePath, line: i + 1, rule: regra.id, allow: efeito.id, reason: efeito.motivo });
        continue;
      }
      let pontos = regra.pontos;
      let nota = '';
      if (efeito?.efeito === 'reduz') { pontos = Math.ceil(pontos / 2); nota = ` (allowlist: ${efeito.titulo})`; }
      if (ehTesteDoc) { pontos = Math.ceil(pontos * 0.3); nota += ' (teste/doc: força reduzida)'; }
      // mesma regra repetida não infla infinito: no máx. 3 linhas contam
      const ja = porRegra.get(regra.id) ?? 0;
      porRegra.set(regra.id, ja + 1);
      if (ja < 3) score += pontos;
      // Combo só com sinal forte: linha minificada (8) + exec qualquer num
      // bundle não é "esconde + executa".
      if (pontos >= 14) categorias.add(regra.categoria);
      findings.push({
        path: filePath, line: i + 1, rule: regra.id, categoria: regra.categoria,
        severity: severidade(pontos), points: pontos, source: 'antivirus',
        reason: `${regra.titulo}: ${regra.motivo}${nota}`,
        excerpt: trechoSeguro(linha),
      });
    }
  });

  for (const combo of COMBOS) {
    const tem = combo.precisa.every((c) => categorias.has(c))
      && combo.tambem.some((c) => categorias.has(c));
    if (!tem) continue;
    score += combo.pontos;
    findings.push({
      path: filePath, line: null, rule: combo.id, categoria: 'combinacao',
      severity: 'alta', points: combo.pontos, source: 'antivirus',
      reason: `${combo.titulo}: ${combo.motivo}`, excerpt: '',
    });
  }

  score = Math.min(100, score);
  findings.sort((a, b) => b.points - a.points || (a.line ?? 0) - (b.line ?? 0));
  return { path: filePath, score, verdict: veredito(score), findings, suppressed, lines: linhas.length };
}

const MAX_BYTES = 2 * 1024 * 1024;

// Analisa um arquivo de código/script. Binário e segredo não são abertos aqui
// (quem chama já filtra segredo; binário é detectado pelo byte nulo).
export function analyzeFile(p, st = null) {
  if (isDeclarationFile(p)) return { path: p, score: 0, verdict: veredito(0), findings: [],
    suppressed: [], lines: 0, skipped: 'declaração de tipos (.d.ts) não executa' };
  if (isModulePath(p)) return { path: p, score: 0, verdict: veredito(0), findings: [],
    suppressed: [], lines: 0, skipped: 'pasta de módulos: código de dependência não é acusado' };
  const ext = path.extname(p).toLowerCase();
  let size = st?.size ?? null;
  if (size === null) { try { size = fs.statSync(p).size; } catch { return null; } }
  if (size > MAX_BYTES) return { path: p, score: 0, verdict: veredito(0), findings: [], suppressed: [], lines: 0, skipped: 'grande demais pra análise linha a linha (>2 MB)' };
  let buf;
  try { buf = fs.readFileSync(p); } catch { return null; }
  if (buf.includes(0)) return null; // binário: heurística de magic bytes cuida
  const text = buf.toString('utf8');
  const temShebang = text.startsWith('#!');
  if (!CODE_EXT.has(ext) && !temShebang) return null;
  const r = analyzeText(text, { path: p });
  r.hash = crypto.createHash('sha256').update(buf).digest('hex');
  return r;
}

// Versão assíncrona pra varredura em paralelo (pool em virus.js).
export async function analyzeFileAsync(p, st = null) {
  if (isDeclarationFile(p)) return { path: p, score: 0, verdict: veredito(0), findings: [],
    suppressed: [], lines: 0, skipped: 'declaração de tipos (.d.ts) não executa' };
  if (isModulePath(p)) return { path: p, score: 0, verdict: veredito(0), findings: [],
    suppressed: [], lines: 0, skipped: 'pasta de módulos: código de dependência não é acusado' };
  const ext = path.extname(p).toLowerCase();
  let size = st?.size ?? null;
  if (size === null) { try { size = (await fs.promises.stat(p)).size; } catch { return null; } }
  if (size > MAX_BYTES) return { path: p, score: 0, verdict: veredito(0), findings: [], suppressed: [], lines: 0, skipped: 'grande demais pra análise linha a linha (>2 MB)' };
  let buf;
  try { buf = await fs.promises.readFile(p); } catch { return null; }
  if (buf.includes(0)) return null;
  const text = buf.toString('utf8');
  if (!CODE_EXT.has(ext) && !text.startsWith('#!')) return null;
  const r = analyzeText(text, { path: p });
  r.hash = crypto.createHash('sha256').update(buf).digest('hex');
  return r;
}

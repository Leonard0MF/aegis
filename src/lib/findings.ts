import type { ScanResult, SecurityCheck } from "@/types/scan";
import { remediationFor } from "./remediation";
import { LEVEL_LABEL, levelOf, type Level } from "./severity";

/**
 * Achados no formato de relatório de segurança ofensiva:
 *   1. O que encontramos  (a evidência coletada no scan)
 *   2. Como um atacante poderia usar isso (cenário concreto e realista; sem payloads nem comandos)
 *   3. Como corrigir (passos curtos)
 * e ordenados pelo impacto real, não pela ordem das categorias.
 */

type Ctx = Pick<ScanResult, "domain" | "tech" | "email" | "wordpress">;

interface Playbook {
  /** 1 (cosmético) a 10 (comprometimento direto) */
  impact: number | ((c: SecurityCheck) => number);
  attack: (c: SecurityCheck, r: Ctx) => string;
  /** passos; omitido = recomendação contextual de remediation.ts */
  fix?: (c: SecurityCheck, r: Ctx) => string[];
}

const isWp = (r: Ctx) => !!r.tech?.some((t) => t.name === "WordPress");

const PLAYBOOK: Record<string, Playbook> = {
  /* ---- exposição confirmada ---- */
  "exposed-files": {
    impact: (c) => (c.cap !== undefined && c.cap <= 20 ? 10 : 8),
    attack: () =>
      "Arquivos assim são procurados de forma automatizada o tempo todo. Um .env ou backup costuma trazer a senha do banco, chaves de API e de e-mail; um .git exposto entrega o código-fonte e o histórico, com credenciais que já foram commitadas. Com isso, o atacante entra direto no banco ou nos serviços pagos da empresa, sem precisar explorar nenhuma falha.",
    fix: () => [
      "Bloqueie o acesso público aos caminhos listados (regra no servidor ou remova os arquivos do diretório público).",
      "Considere comprometida toda credencial que estava nesses arquivos: troque senhas e chaves agora.",
      "Revise os logs de acesso para ver se alguém já baixou os arquivos.",
    ],
  },
  "wp-debug-log": {
    impact: 7,
    attack: () =>
      "O log de depuração mostra caminhos internos do servidor, nomes de plugins com erro e às vezes trechos de consultas ou dados de usuários. É um mapa pronto para escolher onde atacar e, se houver credencial ou token no log, acesso direto.",
    fix: () => [
      "Desligue WP_DEBUG_LOG (e WP_DEBUG_DISPLAY) no wp-config.php de produção.",
      "Apague wp-content/debug.log e bloqueie arquivos .log no servidor.",
      "Leia o log antes de apagar: se aparecer senha, token ou dado pessoal, troque a credencial e avalie a notificação.",
    ],
  },
  "open-ports": {
    impact: 8,
    attack: () =>
      "Banco de dados, painel de administração ou acesso remoto aberto para a internet recebe tentativas automáticas de login e de exploração em minutos. Uma senha fraca ou uma versão desatualizada vira acesso direto ao servidor ou aos dados.",
    fix: () => [
      "Feche no firewall as portas listadas; libere só para os IPs que precisam (VPN, escritório).",
      "Se o serviço precisa ficar exposto, exija autenticação forte e mantenha-o atualizado.",
    ],
  },
  takeover: {
    impact: 9,
    attack: (c, r) =>
      `O subdomínio aponta para um recurso que não existe mais. Qualquer pessoa pode criar esse recurso no provedor e passar a servir páginas em um endereço oficial de ${r.domain}: páginas de login falsas, downloads maliciosos, ou ler cookies do domínio principal.`,
    fix: () => [
      "Remova o registro DNS (CNAME) do subdomínio listado, ou recrie o recurso no provedor em nome da empresa.",
      "Inclua a remoção do DNS no processo de desativar qualquer serviço externo.",
    ],
  },
  reputation: {
    impact: 8,
    attack: () =>
      "Estar numa lista de bloqueio costuma indicar que o site ou o servidor já foi usado para spam, phishing ou malware, geralmente por um comprometimento anterior. Além do risco ativo para os visitantes, e-mails da empresa passam a ir para o spam e navegadores podem exibir alertas.",
    fix: () => [
      "Procure sinais de comprometimento: arquivos modificados, usuários administradores desconhecidos, scripts injetados.",
      "Limpe e atualize tudo, troque as senhas de administração e de hospedagem.",
      "Peça a remoção na lista que acusou o domínio, informando o que foi corrigido.",
    ],
  },
  "vulns-kev": {
    impact: 9,
    attack: () =>
      "Esta CVE está no catálogo CISA KEV: há exploração confirmada acontecendo agora, com ferramentas públicas. Robôs varrem a internet atrás de versões vulneráveis, então um site exposto pode ser comprometido sem nenhum ataque direcionado.",
    fix: (c) => [
      "Atualize o software afetado para a versão corrigida hoje, não na próxima janela de manutenção.",
      ...(/inferida/.test(c.detail) ? ["A versão foi inferida de uma única fonte: confirme no servidor qual versão está instalada."] : []),
      "Depois de atualizar, verifique se não há sinais de comprometimento anterior.",
    ],
  },
  vulns: {
    impact: (c) => (c.status === "fail" ? 7 : 4),
    attack: () =>
      "Com a versão exata em mãos, o atacante consulta as mesmas bases públicas e testa só as falhas conhecidas daquela versão. Falhas críticas de CMS e plugins costumam ganhar ferramentas de exploração automatizada poucos dias depois de publicadas.",
    fix: (c) => [
      "Atualize os itens listados para a versão corrigida indicada em cada CVE.",
      ...(/backport/.test(c.detail) ? ["Para nginx/Apache/OpenSSL do pacote da distribuição, confirme no changelog do pacote se a correção já veio por backport."] : []),
      "Ative atualizações automáticas onde for possível (core e plugins do WordPress, pacotes de segurança do sistema).",
    ],
  },

  /* ---- e-mail ---- */
  dmarc: {
    impact: (c) => (c.status === "fail" ? 7 : 6),
    attack: (c, r) =>
      `Sem DMARC aplicado, alguém pode enviar e-mails com o remetente @${r.domain} (por exemplo, financeiro@${r.domain}) para clientes e fornecedores pedindo pagamento de um boleto ou PIX "atualizado". Os provedores de e-mail não têm instrução para bloquear a mensagem, e ela chega com o seu domínio legítimo no remetente.`,
  },
  spf: {
    impact: (c) => (c.status === "fail" ? 6 : 4),
    attack: (c, r) =>
      `Sem um SPF que restrinja os remetentes, qualquer servidor pode enviar e-mail como @${r.domain}. Isso facilita golpes de cobrança e phishing em nome da empresa e prejudica a entrega dos e-mails legítimos.`,
  },
  "mta-sts": {
    impact: 2,
    attack: () =>
      "Sem MTA-STS, um atacante posicionado na rede entre o servidor remetente e o seu pode forçar a entrega sem criptografia e ler e-mails recebidos. É um ataque que exige posição privilegiada na rede, por isso é de baixo risco para a maioria dos sites.",
  },

  /* ---- transporte / TLS ---- */
  "tls-cert": {
    impact: 8,
    attack: () =>
      "Com certificado inválido, o navegador mostra um alerta e muitos visitantes aprendem a ignorá-lo. Isso abre espaço para alguém na mesma rede (Wi-Fi público, por exemplo) se passar pelo site e capturar senhas e dados de formulários.",
  },
  "tls-expiry": {
    impact: (c) => (c.status === "fail" ? 8 : 4),
    attack: () =>
      "Quando o certificado vence, o site fica inacessível para a maioria dos visitantes com um alerta de segurança, o que interrompe vendas e acessos e ensina os usuários a ignorar alertas.",
  },
  "http-redirect": {
    impact: 5,
    attack: () =>
      "Quem digita o endereço sem https:// cai na versão sem criptografia. Em uma rede compartilhada, um atacante pode alterar essa página ou capturar o que é digitado nela antes de o usuário chegar ao HTTPS.",
  },
  hsts: {
    impact: 4,
    attack: () =>
      "Sem HSTS, o navegador aceita abrir o site por HTTP. Em Wi-Fi público, um atacante pode interceptar a primeira requisição e manter a vítima numa versão sem criptografia (ataque de SSL stripping).",
  },
  "tls-legacy": {
    impact: 4,
    attack: () =>
      "TLS 1.0/1.1 têm fraquezas conhecidas e permitem ataques de rebaixamento de protocolo por quem está na rede. Também reprovam auditorias como PCI DSS.",
  },
  "tls-weak-cipher": {
    impact: 5,
    attack: () => "Cifras fracas permitem que um atacante que grave o tráfego consiga decifrá-lo depois, com esforço computacional viável.",
  },
  "tls-key": { impact: 5, attack: () => "Chave curta demais pode ser quebrada, o que permitiria se passar pelo site." },
  "tls-sig": { impact: 4, attack: () => "Assinatura com SHA-1/MD5 é sujeita a colisão: em tese permite forjar um certificado aceito para o domínio." },
  "tls-protocol": { impact: 6, attack: () => "Protocolo antigo negociado por padrão expõe todo o tráfego a ataques conhecidos de quem está na rede." },
  "tls-13": { impact: 1, attack: () => "Sem impacto direto de segurança: TLS 1.2 bem configurado continua seguro. TLS 1.3 só traz handshake mais rápido e cifras modernas por padrão." },

  /* ---- headers e cookies ---- */
  csp: {
    impact: (c) => (c.status === "fail" ? 4 : c.weight <= 3 ? 2 : 3),
    attack: (c, r) =>
      isWp(r) && /unsafe-inline/.test(c.detail)
        ? "Se um plugin vulnerável permitir injetar conteúdo na página (XSS), a política atual não impede o script injetado de rodar. Em WordPress isso é comum e é por isso que o resto da política deve ser restritivo: limitar de onde scripts e formulários podem vir reduz o que o script injetado consegue fazer."
        : "Sem uma CSP restritiva, uma falha de XSS em qualquer parte do site deixa o atacante rodar o código que quiser no navegador do visitante: roubar a sessão de um administrador, trocar os dados de pagamento exibidos ou capturar o que é digitado.",
  },
  "x-frame": {
    impact: 3,
    attack: () =>
      "O site pode ser carregado invisível dentro de outra página. A vítima acha que clica num botão inocente e, na verdade, clica numa ação do seu site em que está logada (clickjacking).",
  },
  xcto: { impact: 2, attack: () => "Sem nosniff, o navegador pode interpretar um arquivo enviado por usuário (imagem, texto) como script e executá-lo." },
  referrer: { impact: 1, attack: () => "Endereços completos, às vezes com tokens ou dados na URL, vazam para sites externos linkados." },
  permissions: { impact: 1, attack: () => "Impacto baixo: sem a política, um script de terceiro comprometido pode pedir acesso a câmera, microfone ou localização." },
  "info-leak": {
    impact: 2,
    attack: () => "A versão anunciada no header diz exatamente quais falhas conhecidas testar, poupando a fase de reconhecimento do atacante.",
  },
  "security-txt": {
    impact: 1,
    attack: () => "Não é uma falha. Sem um canal publicado, quem encontra uma vulnerabilidade não sabe a quem avisar, e o aviso pode nunca chegar ou chegar publicamente.",
  },
  "cookie-secure": {
    impact: 4,
    attack: () => "Cookies sem Secure podem ser enviados por HTTP e capturados em rede compartilhada. Se for um cookie de sessão, o atacante entra na conta sem senha.",
  },
  "cookie-httponly": {
    impact: 3,
    attack: () => "Cookies sem HttpOnly podem ser lidos por JavaScript: qualquer XSS no site vira roubo de sessão.",
  },
  "cookie-samesite": {
    impact: 2,
    attack: () => "Sem SameSite, outro site pode disparar ações em nome do usuário logado (CSRF), dependendo de como o site valida os formulários.",
  },

  /* ---- DNS e superfície ---- */
  caa: { impact: 2, attack: () => "Qualquer autoridade certificadora pode emitir certificado para o domínio; um erro ou fraude em uma delas facilita se passar pelo site." },
  dnssec: { impact: 2, attack: () => "Sem DNSSEC, respostas DNS podem ser forjadas em ataques de envenenamento de cache, levando visitantes a um servidor falso." },
  "internal-ip": { impact: 3, attack: () => "IPs internos no DNS público revelam a estrutura da rede interna e ajudam a planejar um ataque depois de um primeiro acesso." },

  /* ---- WordPress ---- */
  "wp-users": {
    impact: 5,
    attack: (c, r) =>
      `A lista de logins está pública. Com ela, o atacante tem metade das credenciais: só falta a senha. Ferramentas automatizadas testam senhas vazadas e comuns contra esses logins no wp-login.php${r.wordpress?.xmlrpc ? " e no xmlrpc.php, que também está ativo" : ""}. Um administrador com senha fraca ou reutilizada dá controle total do site.`,
    fix: () => [
      "Restrinja /wp-json/wp/v2/users a usuários logados e bloqueie o redirecionamento de /?author=N (plugin de segurança ou regra no servidor).",
      "Ative autenticação em dois fatores para todos os administradores e editores.",
      "Use logins diferentes do nome público do autor e limite tentativas de login.",
    ],
  },
  "wp-xmlrpc": {
    impact: 3,
    attack: () =>
      "O xmlrpc.php aceita várias tentativas de senha numa única requisição, o que acelera ataques de senha e contorna limites de tentativas do formulário de login. Também já foi usado para amplificar ataques de negação de serviço (pingback).",
  },
  "wp-uploads-listing": {
    impact: 4,
    attack: () =>
      "Qualquer pessoa vê todos os arquivos já enviados ao site, inclusive os que não estão linkados em nenhuma página: contratos, planilhas, currículos, backups gerados por plugins.",
  },
  "cms-version": {
    impact: 2,
    attack: () =>
      "A versão exata do CMS diz ao atacante quais CVEs testar, sem tentativa e erro. Esconder a versão não corrige nada: só tira o atalho. A proteção real é manter tudo atualizado.",
  },
  "wp-default-files": {
    impact: 1,
    attack: () => "Confirmam que o site é WordPress e, em versões antigas, revelavam a versão. Impacto baixo por si só.",
  },
};

export interface Finding {
  check: SecurityCheck;
  impact: number;
  found: string;
  attack: string;
  fix: string[];
}

const DEFAULT_ATTACK = "Configuração abaixo do recomendado; isoladamente o risco é baixo, mas soma com outras falhas.";

/** Ordem por impacto real: impacto do achado, falha antes de atenção, confirmado antes de inferido. */
export function findings(checks: SecurityCheck[], r: Ctx): Finding[] {
  return checks
    .filter((c) => (c.status === "fail" || c.status === "warn") && !c.optional)
    .map((c) => {
      const p = PLAYBOOK[c.id] ?? PLAYBOOK[c.id.split(":")[0]];
      const base = p ? (typeof p.impact === "function" ? p.impact(c) : p.impact) : 2;
      const impact = base + (c.status === "fail" ? 1 : 0) + (c.confidence === "confirmed" ? 1 : 0);
      const fallback = remediationFor(c, r);
      return {
        check: c,
        impact,
        found: c.detail,
        attack: p ? p.attack(c, r) : DEFAULT_ATTACK,
        fix: p?.fix ? p.fix(c, r) : fallback ? [fallback] : [],
      };
    })
    .sort((a, b) => b.impact - a.impact || b.check.weight - a.check.weight);
}

/** Rótulo de impacto (mesma escala do app e do relatório) */
export const impactLabel = (n: number) => LEVEL_LABEL[levelOf(n)];

/** Contagem por nível: achados abertos por severidade + checks aprovados como "OK" */
export function levelCounts(checks: SecurityCheck[], r: Ctx): Record<Level, number> {
  const counts: Record<Level, number> = { critical: 0, high: 0, medium: 0, low: 0, ok: 0 };
  for (const f of findings(checks, r)) counts[levelOf(f.impact)]++;
  counts.ok = checks.filter((c) => c.status === "pass").length;
  return counts;
}

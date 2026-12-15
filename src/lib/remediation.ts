import type { ScanResult, SecurityCheck } from "@/types/scan";

/** Como corrigir cada verificação (texto curto para relatórios). Chave = id do SecurityCheck. */
export const REMEDIATION: Record<string, string> = {
  /* TLS */
  "tls-cert": "Instale um certificado válido emitido para o domínio (ex.: Let's Encrypt), com a cadeia intermediária completa.",
  "tls-expiry": "Renove o certificado e automatize a renovação (ACME/certbot ou o painel do provedor).",
  "tls-protocol": "Negocie TLS 1.2 ou superior; desative SSLv3, TLS 1.0 e TLS 1.1 no servidor ou CDN.",
  "tls-legacy": "Desative TLS 1.0 e 1.1: são vulneráveis e foram descontinuados (RFC 8996).",
  "tls-13": "Habilite TLS 1.3: handshake mais rápido e só cifras modernas.",
  "tls-weak-cipher": "Remova cifras sem forward secrecy ou com RC4/3DES/CBC; prefira ECDHE + AES-GCM/ChaCha20.",
  "tls-key": "Use chave RSA de 2048 bits ou mais, ou ECDSA P-256.",
  "tls-sig": "Reemita o certificado com assinatura SHA-256 ou superior.",
  "tls-ocsp": "Ative OCSP stapling no servidor para acelerar e proteger a validação do certificado.",
  /* transporte */
  hsts: "Envie Strict-Transport-Security: max-age=31536000; includeSubDomains.",
  "hsts-subdomains": "Inclua includeSubDomains no HSTS (e, quando todos os subdomínios tiverem HTTPS, preload).",
  "http-redirect": "Redirecione todo acesso HTTP para HTTPS com 301.",
  /* headers */
  csp: "Defina uma Content-Security-Policy com nonce ou hash em script-src, sem 'unsafe-inline'/'unsafe-eval', e frame-ancestors 'none'.",
  "x-frame": "Bloqueie o carregamento em iframes: X-Frame-Options: DENY ou CSP frame-ancestors 'none'.",
  xcto: "Envie X-Content-Type-Options: nosniff.",
  referrer: "Envie Referrer-Policy: strict-origin-when-cross-origin.",
  permissions: "Envie Permissions-Policy desligando o que o site não usa (camera=(), microphone=(), geolocation=()).",
  "info-leak": "Remova headers que revelam versão de software (Server, X-Powered-By, X-AspNet-Version).",
  "security-txt": "Publique /.well-known/security.txt (RFC 9116) com Contact e Expires.",
  /* cookies */
  cookies: "Marque cookies de sessão com Secure, HttpOnly e SameSite=Lax ou Strict.",
  "cookie-secure": "Adicione o atributo Secure aos cookies para que só trafeguem por HTTPS.",
  "cookie-httponly": "Adicione HttpOnly aos cookies de sessão para que JavaScript não consiga lê-los.",
  "cookie-samesite": "Defina SameSite=Lax (ou Strict) para reduzir o risco de CSRF.",
  /* DNS */
  caa: "Publique registros CAA autorizando só as autoridades que você usa (ex.: 0 issue \"letsencrypt.org\").",
  dnssec: "Ative DNSSEC no provedor de DNS e publique o registro DS no registrador.",
  /* e-mail */
  spf: "Publique um SPF terminando em -all (ou \"v=spf1 -all\" se o domínio não envia e-mail).",
  dmarc: "Publique DMARC em _dmarc com p=quarantine ou p=reject e rua= para receber relatórios.",
  dkim: "Ative a assinatura DKIM no provedor de e-mail e publique a chave no DNS.",
  "mta-sts": "Publique MTA-STS (_mta-sts TXT + política em https://mta-sts.<domínio>/.well-known/mta-sts.txt).",
  "tls-rpt": "Publique _smtp._tls com rua= para receber relatórios de falhas de TLS na entrega de e-mail.",
  /* CMS */
  "cms-version":
    "Mantenha o CMS atualizado (é o que de fato protege) e pare de anunciar a versão: remova a meta generator e o <generator> do feed (no WordPress, filtro the_generator retornando vazio), bloqueie readme.html no servidor e, se possível, tire o ?ver= dos assets de /wp-includes/.",
  "wp-users": "Bloqueie a listagem de usuários para visitantes: restrinja /wp-json/wp/v2/users a usuários autenticados (plugin de segurança ou filtro rest_endpoints) e impeça o redirecionamento de /?author=N. Use logins diferentes do nome público e 2FA.",
  "wp-xmlrpc": "Se nada usa XML-RPC (app móvel antigo, Jetpack), bloqueie xmlrpc.php no servidor ou desative por plugin.",
  "wp-debug-log": "Desative WP_DEBUG_LOG em produção, apague wp-content/debug.log e bloqueie *.log no servidor. Revise o log para ver se vazou alguma credencial e, se sim, troque-a.",
  "wp-uploads-listing": "Desative a listagem de diretórios (Options -Indexes no Apache, autoindex off no nginx) ou coloque um index.php vazio em uploads/.",
  "wp-default-files": "Apague ou bloqueie readme.html e license.txt na raiz do WordPress (voltam a cada atualização: automatize).",
  "wp-components": "Remova plugins e temas que não usa e mantenha os demais atualizados.",
  /* vulnerabilidades */
  vulns: "Atualize as bibliotecas e servidores afetados para a versão corrigida indicada em cada CVE.",
  "vulns-kev": "Prioridade máxima: estas CVEs estão sendo exploradas ativamente (CISA KEV). Atualize imediatamente.",
  /* reputação */
  reputation: "Investigue o motivo da listagem, limpe o comprometimento e peça a remoção à lista que acusou o domínio.",
  /* superfície */
  surface: "Revise os subdomínios públicos e desative os que não estão em uso.",
  takeover: "Remova o registro DNS que aponta para o serviço desativado (risco de sequestro do subdomínio).",
  "sensitive-subs": "Restrinja o acesso a painéis, ambientes de teste e admin (VPN, IP allowlist ou autenticação).",
  "internal-ip": "Remova do DNS público os registros que apontam para IPs internos.",
  /* exposição */
  "exposed-files": "Bloqueie o acesso público a arquivos sensíveis (.env, .git, backups) e troque credenciais expostas.",
  "open-ports": "Feche no firewall as portas que não precisam estar expostas à internet.",
};

const byId = (id: string) => REMEDIATION[id] ?? REMEDIATION[id.split(":")[0]] ?? null;

/**
 * Recomendação para um check, ajustada ao contexto do scan (CMS, política atual, porte do site).
 * Sem `r`, devolve o texto genérico.
 */
export function remediationFor(c: Pick<SecurityCheck, "id" | "detail">, r?: Pick<ScanResult, "tech" | "email">): string | null {
  const wordpress = r?.tech?.some((t) => t.name === "WordPress");
  switch (c.id) {
    case "csp":
      if (wordpress && /unsafe-inline/.test(c.detail)) {
        return (
          "Em WordPress, trocar 'unsafe-inline' por nonce/hash em script-src costuma quebrar plugins e o editor. " +
          "Mantenha-o por ora e endureça o resto da política: object-src 'none', base-uri 'self', form-action 'self', " +
          "frame-ancestors 'self' e script-src limitado aos domínios que o site realmente usa (sem *, https: ou data:). " +
          "Publique primeiro como Content-Security-Policy-Report-Only para ver o que quebraria."
        );
      }
      break;
    case "dmarc": {
      const d = r?.email?.dmarc;
      const policy = d?.inheritedFrom ? (d.subdomainPolicy ?? d.policy) : d?.policy;
      if ((d?.record && policy === "none") || /^Política none/.test(c.detail)) {
        return (
          (d && !d.reporting ? "Adicione rua=mailto:… ao registro para receber os relatórios agregados. " : "") +
          "Antes de subir para quarantine/reject, confirme nos relatórios que SPF e DKIM passam alinhados com o seu domínio " +
          "para todos os serviços que enviam em seu nome (caixa de e-mail, newsletter, emissor de nota fiscal, CRM, site). " +
          "Senão, e-mails legítimos vão para o spam ou são recusados. Depois suba em etapas: quarantine com pct=25, 50, 100 e, por fim, reject."
        );
      }
      break;
    }
    case "security-txt":
      return "Opcional para sites pequenos: publique /.well-known/security.txt (RFC 9116) com Contact (e-mail de segurança) e Expires, para quem achar uma falha saber a quem avisar.";
    case "mta-sts":
      return "Opcional para sites pequenos: MTA-STS obriga TLS na entrega de e-mails para o seu domínio. Vale a pena se o e-mail é crítico; exige o registro _mta-sts e a política em https://mta-sts.<domínio>/.well-known/mta-sts.txt.";
  }
  return byId(c.id);
}

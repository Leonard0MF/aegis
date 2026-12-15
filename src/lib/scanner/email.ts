import dns from "node:dns/promises";
import type { DnsInfo, EmailInfo, SecurityCheck } from "@/types/scan";
import { check } from "./checks";
import { request } from "./http";
import { plural } from "@/lib/plural";

/** Seletores DKIM genéricos, testados sempre. */
const DKIM_SELECTORS = [
  "google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2",
  "dkim", "mail", "smtp", "mandrill", "zoho", "protonmail", "fm1", "amazonses",
];

/**
 * Provedores reconhecidos pelo MX ou pelos include: do SPF, com os seletores que eles usam.
 * `fixed`: o provedor usa sempre esses seletores, então não achar chave neles quer dizer que o DKIM não
 * foi ativado lá. Sem `fixed`, o seletor é escolhido pelo cliente e não achar não prova nada.
 */
export const MAIL_PROVIDERS: { name: string; mx?: RegExp; spf?: RegExp; selectors: string[]; fixed: boolean }[] = [
  { name: "Google Workspace", mx: /(^|\.)(google|googlemail)\.com\.?$/i, spf: /_spf\.google\.com/i, selectors: ["google"], fixed: true },
  { name: "Microsoft 365", mx: /\.mail\.protection\.outlook\.com\.?$/i, spf: /spf\.protection\.outlook\.com/i, selectors: ["selector1", "selector2"], fixed: true },
  { name: "Proton Mail", mx: /(^|\.)protonmail\.ch\.?$/i, spf: /_spf\.protonmail\.ch/i, selectors: ["protonmail", "protonmail2", "protonmail3"], fixed: true },
  { name: "Fastmail", mx: /(^|\.)messagingengine\.com\.?$/i, spf: /spf\.messagingengine\.com/i, selectors: ["fm1", "fm2", "fm3"], fixed: true },
  { name: "Zoho Mail", mx: /(^|\.)zoho(mail)?\.(com|eu|in)\.?$/i, spf: /zoho\.(com|eu|in)/i, selectors: ["zmail", "zoho"], fixed: false },
  { name: "Mailgun", mx: /(^|\.)mailgun\.org\.?$/i, spf: /mailgun\.org/i, selectors: ["mx", "k1", "smtp", "pic"], fixed: false },
  { name: "SendGrid", spf: /sendgrid\.net/i, selectors: ["s1", "s2", "smtpapi"], fixed: false },
  { name: "Mailchimp/Mandrill", spf: /(servers\.mcsv\.net|spf\.mandrillapp\.com)/i, selectors: ["k1", "k2", "k3", "mandrill"], fixed: false },
  // a Hostinger usa hostingermail-a/-b/-c hoje; hostingermail1-3, default e hostinger em contas antigas
  {
    name: "Hostinger",
    mx: /(^|\.)hostinger\.(com|io)\.?$/i,
    spf: /hostinger\.(com|io)/i,
    selectors: ["hostingermail-a", "hostingermail-b", "hostingermail-c", "hostingermail1", "hostingermail2", "hostingermail3", "default", "hostinger"],
    fixed: false,
  },
  { name: "Amazon SES", mx: /amazonaws\.com\.?$/i, spf: /amazonses\.com/i, selectors: [], fixed: false },
];

/** Registro DKIM com chave: "p=" vazio é chave revogada (RFC 6376 §3.6.1), não conta. */
export const hasDkimKey = (r: string) => /(^|;)\s*p=\s*[A-Za-z0-9+/]/i.test(r);

/** Registro DKIM com "p=" vazio: é assim que a RFC 6376 manda revogar uma chave. Não é falha. */
export const isRevokedDkim = (r: string) => /(^|;)\s*p=\s*(;|$)/i.test(r.trim());

export function mailProviders(mx: string[], spf: string | null): EmailInfo["mailProviders"] {
  return MAIL_PROVIDERS.filter((p) => (p.mx && mx.some((h) => p.mx!.test(h))) || (p.spf && spf && p.spf.test(spf))).map(
    ({ name, selectors, fixed }) => ({ name, selectors, fixed }),
  );
}

const txt = (name: string) =>
  dns.resolveTxt(name).then(
    (r) => r.map((chunks) => chunks.join("")),
    () => [] as string[],
  );

/** Conta lookups DNS do SPF (limite da RFC 7208: 10), seguindo include/redirect. */
async function spfLookups(record: string, depth = 0, seen = new Set<string>()): Promise<number> {
  if (depth > 5) return 0;
  const terms = record.split(/\s+/).slice(1);
  let count = 0;
  const nested: string[] = [];
  for (const t of terms) {
    const term = t.replace(/^[+~?-]/, "").toLowerCase();
    if (/^(a|mx|ptr)([:/]|$)/.test(term) || term.startsWith("exists:")) count++;
    const inc = /^include:(.+)$/.exec(term)?.[1] ?? /^redirect=(.+)$/.exec(term)?.[1];
    if (inc) {
      count++;
      // teto de nomes distintos: um SPF malicioso não consegue disparar centenas de consultas
      if (!seen.has(inc) && seen.size < 20) {
        seen.add(inc);
        nested.push(inc);
      }
    }
  }
  const sub = await Promise.all(
    nested.map(async (name) => {
      const rec = (await txt(name)).find((r) => /^v=spf1\b/i.test(r));
      return rec ? spfLookups(rec, depth + 1, seen) : 0;
    }),
  );
  return count + sub.reduce((a, b) => a + b, 0);
}

/** DNSSEC via DNS-over-HTTPS: o resolvedor valida e devolve o bit AD. */
async function dnssec(domain: string): Promise<boolean | null> {
  try {
    const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=SOA&do=1`, {
      signal: AbortSignal.timeout(5000),
      headers: { Accept: "application/dns-json" },
    });
    if (!r.ok) return null;
    const j = (await r.json()) as { AD?: boolean; Status?: number };
    return j.Status === 0 ? !!j.AD : null;
  } catch {
    return null;
  }
}

async function mtaSts(domain: string): Promise<EmailInfo["mtaSts"]> {
  const rec = (await txt(`_mta-sts.${domain}`)).some((r) => /^v=STSv1/i.test(r));
  if (!rec) return { record: false, mode: null };
  const res = await request(new URL(`https://mta-sts.${domain}/.well-known/mta-sts.txt`), {
    maxBody: 4096,
    timeoutMs: 5000,
  });
  const mode = res?.status === 200 ? /^mode:\s*(\w+)/im.exec(res.body)?.[1]?.toLowerCase() ?? null : null;
  return { record: true, mode };
}

/** pct= do DMARC; ausente ou inválido vale 100 (RFC 7489) */
function pctOf(raw: string | null): number {
  const n = Number(raw ?? 100);
  return Number.isFinite(n) ? Math.min(100, Math.max(0, n)) : 100;
}

export async function inspectEmail(domain: string, base: DnsInfo): Promise<EmailInfo> {
  const spfRecord = base.spf;
  const allTerm = (spfRecord ?? "").split(/\s+/).find((t) => /^[+~?-]?all$/i.test(t));
  const dm = base.dmarc ?? "";
  const tag = (k: string) => new RegExp(`(?:^|;)\\s*${k}\\s*=\\s*([^;\\s]+)`, "i").exec(dm)?.[1]?.toLowerCase() ?? null;

  const providers = mailProviders(base.mx, spfRecord) ?? [];
  const selectors = [...new Set([...providers.flatMap((p) => p.selectors), ...DKIM_SELECTORS])];
  const [lookups, dkim, sts, rpt, sec] = await Promise.all([
    spfRecord ? spfLookups(spfRecord) : Promise.resolve(0),
    Promise.all(
      selectors.map(async (s) => {
        const recs = await txt(`${s}._domainkey.${domain}`);
        return { s, active: recs.some(hasDkimKey), revoked: recs.some(isRevokedDkim) };
      }),
    ),
    mtaSts(domain),
    txt(`_smtp._tls.${domain}`).then((l) => l.some((r) => /^v=TLSRPTv1/i.test(r))),
    dnssec(domain),
  ]);

  return {
    spf: {
      record: spfRecord,
      all: allTerm ? ((allTerm.length === 3 ? "+all" : allTerm.toLowerCase()) as EmailInfo["spf"]["all"]) : null,
      lookups,
      includes: [...(spfRecord ?? "").matchAll(/include:(\S+)/gi)].map((m) => m[1]).slice(0, 10),
    },
    dmarc: {
      record: base.dmarc,
      policy: base.dmarc ? tag("p") : null,
      subdomainPolicy: base.dmarc ? tag("sp") : null,
      pct: pctOf(tag("pct")),
      reporting: !!tag("rua"),
      inheritedFrom: base.dmarcFrom,
    },
    dkim: dkim.filter((d) => d.active).map((d) => d.s),
    dkimRevoked: dkim.filter((d) => !d.active && d.revoked).map((d) => d.s),
    dkimTried: selectors.length,
    mailProviders: providers,
    domain,
    mtaSts: sts,
    tlsRpt: rpt,
    dnssec: sec,
    platform: base.platform ?? null,
  };
}

const REVOKED_NOTE =
  "Seletor revogado não é falha: publicar p= vazio é a forma correta de aposentar uma chave antiga (RFC 6376)";

/**
 * DKIM tem peso 0 (não entra na nota): com chave ativa é OK; sem chave, diz se ela não existe ou se só não
 * sabemos o seletor. Seletores revogados (p= vazio) são listados de forma neutra, nunca como problema.
 */
export function dkimCheck(e: EmailInfo): SecurityCheck {
  const providers = e.mailProviders ?? [];
  const revoked = e.dkimRevoked ?? [];
  const tried = e.dkimTried ? ` (${plural(e.dkimTried, "seletor testado", "seletores testados")})` : "";
  const revokedList = revoked.map((s) => `${s}: revogada (p= vazio, revogação normal)`);
  if (e.dkim.length) {
    const who = providers.filter((p) => p.selectors.some((s) => e.dkim.includes(s))).map((p) => p.name);
    const selectors = [...e.dkim.map((s) => `${s}: ativa`), ...revokedList].join(" · ");
    return check(
      "dkim", "email", "DKIM", 0, "pass",
      `Chave ativa publicada${who.length ? ` (${who.join(", ")})` : ""}. Seletores: ${selectors}${revoked.length ? `. ${REVOKED_NOTE}` : ""}`,
    );
  }
  const revokedTail = revoked.length ? ` Encontrado também: ${revokedList.join(" · ")}. ${REVOKED_NOTE}` : "";
  const fixed = providers.filter((p) => p.fixed);
  if (fixed.length) {
    return check(
      "dkim", "email", "DKIM", 0, "info",
      `Não encontrado: o e-mail é do ${fixed.map((p) => p.name).join(" e ")} e o seletor padrão (${fixed.flatMap((p) => p.selectors).join(", ")}) não tem chave publicada. ` +
        `O DKIM provavelmente não foi ativado nesse provedor${tried}.${revokedTail}`,
      undefined,
      "inconclusive",
    );
  }
  const known = providers.map((p) => p.name);
  // o seletor não é enumerável pelo DNS: não achar não prova que o DKIM está ausente
  return check(
    "dkim", "email", "DKIM", 0, "info",
    `Não encontrado (seletores comuns testados${known.length ? `, incluindo os do ${known.join(", ")}` : ""})${tried}. ` +
      "Seletores DKIM não podem ser listados pelo DNS, então isso não prova que o DKIM está ausente: confira no painel do provedor qual seletor ele usa." +
      revokedTail,
    undefined,
    "inconclusive",
  );
}

export function emailChecks(e: EmailInfo, hasMx: boolean): SecurityCheck[] {
  const out: SecurityCheck[] = [];
  const { spf, dmarc } = e;

  // Subdomínio de plataforma (app.vercel.app): o DNS é da plataforma, o dono não consegue publicar SPF/DMARC
  if (e.platform && !hasMx && !spf.record && !dmarc.record) {
    out.push(
      check(
        "spf", "email", "SPF e DMARC", 0, "info",
        `Não se aplica: o DNS de *.${e.platform} é da plataforma. Num domínio próprio, publique "v=spf1 -all" e DMARC p=reject`,
      ),
    );
    return out;
  }

  // SPF
  if (!spf.record) {
    out.push(
      hasMx
        ? check("spf", "email", "SPF", 5, "fail", "Sem registro SPF: qualquer servidor pode enviar e-mail em nome do domínio")
        : check("spf", "email", "SPF", 3, "warn", "Domínio sem e-mail e sem SPF. Publique \"v=spf1 -all\" para bloquear falsificação"),
    );
  } else if (spf.all === "+all") {
    out.push(check("spf", "email", "SPF", 5, "fail", "SPF com +all: autoriza qualquer remetente (equivale a não ter SPF)"));
  } else if (spf.lookups > 10) {
    out.push(check("spf", "email", "SPF", 5, "fail", `${spf.lookups} consultas DNS (limite 10): o SPF falha com PermError e é ignorado`));
  } else if (spf.all === "?all" || spf.all === null) {
    out.push(check("spf", "email", "SPF", 5, "warn", `Termina em ${spf.all ?? "(sem all)"}: neutro, não bloqueia falsificações`));
  } else {
    out.push(check("spf", "email", "SPF", 5, "pass", `${spf.all} · ${spf.lookups}/10 consultas DNS`));
  }

  // DMARC (herdado do domínio pai: o que vale é sp=, ou p= se não houver sp)
  const effective = dmarc.inheritedFrom ? (dmarc.subdomainPolicy ?? dmarc.policy) : dmarc.policy;
  const from = dmarc.inheritedFrom ? ` (herdado de ${dmarc.inheritedFrom})` : "";
  if (!dmarc.record) {
    out.push(check("dmarc", "email", "DMARC", 6, "fail", "Sem DMARC: e-mails falsificados com o seu domínio chegam à caixa de entrada"));
  } else if (effective === "none") {
    out.push(check("dmarc", "email", "DMARC", 6, "warn", `Política none${from} só monitora: não bloqueia nenhum e-mail falsificado`));
  } else if (dmarc.pct < 100) {
    out.push(check("dmarc", "email", "DMARC", 6, "warn", `${effective}${from}, mas aplicado a só ${dmarc.pct}% das mensagens`));
  } else {
    out.push(
      check("dmarc", "email", "DMARC", 6, "pass", `${effective}${from}${dmarc.reporting ? " · relatórios ativos" : " · sem relatórios (rua)"}`),
    );
  }

  if (hasMx || spf.record) out.push(dkimCheck(e));

  if (hasMx) {
    out.push(
      {
        optional: true, // boa prática; para site pequeno é opcional
        ...check(
          "mta-sts", "email", "MTA-STS", 1,
          e.mtaSts.record && e.mtaSts.mode === "enforce" ? "pass" : "warn",
          !e.mtaSts.record
            ? "Ausente: e-mails recebidos podem ser rebaixados para texto puro (downgrade STARTTLS)"
            : `Política em modo ${e.mtaSts.mode ?? "desconhecido"}${e.mtaSts.mode === "enforce" ? "" : " (só enforce protege)"}`,
        ),
      },
      check(
        "tls-rpt", "email", "TLS-RPT", 0, "info",
        e.tlsRpt
          ? `Registro _smtp._tls.${e.domain ?? "domínio"} publicado: relatórios de falha TLS na entrega ativos`
          : `Sem registro _smtp._tls.${e.domain ?? "domínio"}: você não fica sabendo quando servidores remetentes falham ao negociar TLS com o seu MX`,
      ),
    );
  }

  if (e.dnssec !== null) {
    out.push(
      check(
        "dnssec", "dns", "DNSSEC", 3,
        e.dnssec ? "pass" : "warn",
        e.dnssec ? "Zona assinada e validada" : "Zona sem DNSSEC: respostas DNS podem ser forjadas (cache poisoning)",
      ),
    );
  }
  return out;
}

import type { ScanResult } from "@/types/scan";
import { computeScore } from "@/lib/scoring";
import { buildChecks, check, contextualize } from "./checks";
import { inspectDns } from "./dns";
import { emailChecks, inspectEmail } from "./email";
import { inspectGeo, locateServers } from "./geo";
import { fetchFollowing, probeHttpRedirect, request } from "./http";
import { inspectReputation, reputationChecks } from "./reputation";
import { detectTech } from "./tech";
import { inspectTls, probeTlsVersions } from "./tls";
import { lookupVulns, vulnChecks } from "./vulns";
import { cmsVersionCheck, componentTechs, mergeWpVersion, probeWordPress, probeWpVersion, wpChecks, wpRoot } from "./wordpress";
import type { WpInfo } from "@/types/scan";

/** Prazo total do scan: fica abaixo do maxDuration (60 s) da rota, com folga para montar a resposta */
const SCAN_BUDGET_MS = 45_000;

/** HTML lido da página inicial (para identificar tecnologias) */
const MAX_HTML = 256 * 1024;

export class ScanError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

/** /.well-known/security.txt (RFC 9116): canal oficial para reportar falhas */
async function hasSecurityTxt(domain: string, signal: AbortSignal): Promise<boolean> {
  const r = await request(new URL(`https://${domain}/.well-known/security.txt`), { maxBody: 8192, timeoutMs: 5000, signal });
  return !!r && r.status === 200 && /^contact:/im.test(r.body) && !/<html/i.test(r.body);
}

/** URL final da página, se ainda for o domínio escaneado (ou o www dele); null se redirecionou para outro site */
function sameSite(finalUrl: string, domain: string): string | null {
  const host = new URL(finalUrl).hostname.toLowerCase();
  const d = domain.toLowerCase();
  return host === d || host === `www.${d}` || `www.${host}` === d ? finalUrl : null;
}

/** Executa o scan completo. `ips` já devem ter sido validados como públicos. */
export async function runScan(domain: string, ips: string[]): Promise<ScanResult> {
  const started = Date.now();
  const signal = AbortSignal.timeout(SCAN_BUDGET_MS);

  // geolocalização dos IPs começa já; a dos MX depende do DNS
  const serversGeo = locateServers(ips);
  const dnsP = inspectDns(domain);
  const geoP = dnsP.then((d) => inspectGeo(serversGeo, d.mx));
  const emailP = dnsP.then((d) => inspectEmail(domain, d));

  const [tls, versions, httpsProbe, httpRedirect, dnsInfo, geo, email, reputation, securityTxt] = await Promise.all([
    inspectTls(ips[0], domain),
    probeTlsVersions(ips[0], domain),
    fetchFollowing(`https://${domain}/`, MAX_HTML, signal),
    probeHttpRedirect(domain, signal),
    dnsP,
    geoP,
    emailP,
    inspectReputation(domain, ips[0]),
    hasSecurityTxt(domain, signal),
  ]);

  // Sem HTTPS, avalia os headers que o HTTP devolver
  const probe = httpsProbe ?? (await fetchFollowing(`http://${domain}/`, MAX_HTML, signal));
  if (!tls && !probe) {
    throw new ScanError(`O host ${domain} não respondeu`, 502);
  }
  if (tls) tls.versions = versions;

  let techs = detectTech(probe?.headers ?? null, probe?.body ?? "");

  // WordPress detectado: fontes de versão fora da página (readme.html, feed), só no mesmo site
  const wpBase = probe && techs.some((t) => t.name === "WordPress") ? sameSite(probe.finalUrl, domain) : null;
  let wordpress: WpInfo | undefined;
  if (wpBase) {
    const root = wpRoot(probe!.body, wpBase);
    const versionProbe = await probeWpVersion(root, signal);
    techs = mergeWpVersion(techs, versionProbe, root);
    const core = techs.find((t) => t.name === "WordPress")?.version;
    wordpress = await probeWordPress(domain, root, probe!.body, core, versionProbe.readme.exposed, signal);
    techs = [...techs, ...componentTechs(wordpress)];
  }

  const { vulns, totals: vulnTotals, unavailable, lowConfidence, coverage } = await lookupVulns(techs, signal);

  const overHttps = !!probe && probe.finalUrl.startsWith("https://");
  const checks = contextualize([
    ...buildChecks({
      tls,
      headers: probe?.headers ?? null,
      overHttps,
      httpRedirectsToHttps: httpRedirect,
      dns: dnsInfo,
    }),
    ...emailChecks(email, dnsInfo.mx.length > 0),
    ...vulnChecks(vulns, vulnTotals, techs, unavailable, coverage),
    ...[cmsVersionCheck(techs)].filter((c) => c !== null),
    ...(wordpress ? wpChecks(wordpress) : []),
    ...reputationChecks(reputation),
    // opcional: útil, mas não é proteção; num site pequeno não deve pesar como um header de segurança
    {
      optional: true,
      ...check(
        "security-txt", "headers", "security.txt", 1,
        securityTxt ? "pass" : "warn",
        securityTxt
          ? "/.well-known/security.txt publicado (canal para reportar falhas)"
          : "Sem /.well-known/security.txt: pesquisadores não têm um canal oficial para reportar falhas",
      ),
    },
  ], techs);
  const { score, grade, capReason } = computeScore(checks);

  return {
    domain,
    ip: ips[0],
    ips,
    finalUrl: probe?.finalUrl ?? `https://${domain}/`,
    redirects: probe?.redirects ?? [],
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    score,
    grade,
    capReason,
    tls,
    dns: dnsInfo,
    checks,
    geo,
    email,
    tech: techs.map(({ name, version, category, evidence, versionSources }) => ({
      name, version, category, evidence, ...(versionSources ? { versionSources } : {}),
    })),
    vulns,
    vulnTotals,
    ...(coverage ? { vulnCoverage: coverage } : {}),
    ...(wordpress ? { wordpress } : {}),
    ...(lowConfidence.length ? { vulnsLowConfidence: lowConfidence } : {}),
    reputation,
    securityTxt,
  };
}

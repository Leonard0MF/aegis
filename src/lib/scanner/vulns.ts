import type { SecurityCheck, Severity, VulnCoverage, Vulnerability, VulnTotals } from "@/types/scan";
import { check } from "./checks";
import { matchCve, type NvdConfiguration } from "./cpe";
import { getKev } from "./kev";
import type { DetectedTech } from "./tech";
import { compareVersions as cmp } from "./version";
import { lookupWp, wpIndex } from "./wpvulns";
import { bannerVulns, corroborated } from "@/lib/banner";
import { coverageNote } from "@/lib/coverage";
import { plural, word } from "@/lib/plural";

const TTL_MS = 24 * 60 * 60 * 1000;
const MAX_PER_TECH = 15;
const memo = new Map<string, { at: number; value: Vulnerability[] }>();

/** null = consulta falhou (rede, cota, prazo do scan): não é o mesmo que "nenhuma CVE" */
async function cached(key: string, load: () => Promise<Vulnerability[] | null>): Promise<Vulnerability[] | null> {
  const hit = memo.get(key);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.value;
  const value = await load();
  if (value) {
    memo.set(key, { at: Date.now(), value }); // erro de rede não entra no cache
    if (memo.size > 1000) memo.delete(memo.keys().next().value!);
  }
  return value;
}

/** espera `ms`; false se o sinal abortar antes */
function sleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false);
    const onAbort = () => {
      clearTimeout(t);
      resolve(false);
    };
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const withTimeout = (ms: number, signal?: AbortSignal) =>
  signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms);

export function severityOf(score: number | undefined, label?: string): Severity {
  if (score !== undefined) return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
  const l = (label ?? "").toLowerCase();
  return l === "critical" ? "critical" : l === "high" ? "high" : l === "low" ? "low" : "medium";
}

/* ---------------- OSV (bibliotecas npm) ---------------- */

interface OsvVuln {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  database_specific?: { severity?: string; cvss?: { score?: number } };
  affected?: { ranges?: { events?: { introduced?: string; fixed?: string }[] }[] }[];
}

function osvFixed(v: OsvVuln, version: string): string | undefined {
  for (const a of v.affected ?? []) {
    for (const r of a.ranges ?? []) {
      let introduced = "0";
      for (const e of r.events ?? []) {
        if (e.introduced) introduced = e.introduced;
        if (e.fixed && cmp(version, introduced) >= 0 && cmp(version, e.fixed) < 0) return e.fixed;
      }
    }
  }
  return undefined;
}

async function queryOsv(t: DetectedTech, signal?: AbortSignal): Promise<Vulnerability[] | null> {
  try {
    const r = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: { name: t.npm, ecosystem: "npm" }, version: t.version }),
      signal: withTimeout(8000, signal),
    });
    if (!r.ok) return null;
    const j = (await r.json()) as { vulns?: OsvVuln[] };
    return (j.vulns ?? []).map((v) => {
      const cve = v.aliases?.find((a) => a.startsWith("CVE-"));
      return {
        id: cve ?? v.id,
        aliases: [v.id, ...(v.aliases ?? [])].filter((a) => a !== cve),
        summary: (v.summary || v.details || "").replace(/\s+/g, " ").slice(0, 220),
        severity: severityOf(v.database_specific?.cvss?.score, v.database_specific?.severity === "MODERATE" ? "medium" : v.database_specific?.severity),
        cvss: v.database_specific?.cvss?.score,
        affects: `${t.name} ${t.version}`,
        fixedIn: osvFixed(v, t.version!),
        kev: false,
        url: `https://osv.dev/vulnerability/${v.id}`,
      };
    });
  } catch {
    return null;
  }
}

/* ---------------- NVD (software de servidor, por CPE) ---------------- */

interface NvdMetric {
  cvssData: { baseScore: number; baseSeverity?: string };
  baseSeverity?: string;
}
export interface NvdItem {
  cve: {
    id: string;
    descriptions: { lang: string; value: string }[];
    metrics?: { cvssMetricV40?: NvdMetric[]; cvssMetricV31?: NvdMetric[]; cvssMetricV30?: NvdMetric[]; cvssMetricV2?: NvdMetric[] };
    configurations?: NvdConfiguration[];
  };
}

/**
 * O `virtualMatchString` do NVD devolve CVEs que só citam o produto como plataforma (plugin X em WordPress)
 * ou cujas faixas não incluem a versão. Por isso cada CVE é conferida aqui contra as `configurations`.
 * CVEs que citam o produto como vulnerável mas sem faixa nenhuma voltam com `confidence: "low"`.
 */
export function nvdToVulns(items: NvdItem[], t: Pick<DetectedTech, "name" | "version" | "cpe">): Vulnerability[] {
  const out: Vulnerability[] = [];
  for (const { cve } of items) {
    const verdict = matchCve(cve.configurations, t.cpe!, t.version!);
    const unbounded = !verdict.match && verdict.reason === "unbounded";
    if (!verdict.match && !unbounded) continue;
    const m = cve.metrics;
    const metric = m?.cvssMetricV31?.[0] ?? m?.cvssMetricV30?.[0] ?? m?.cvssMetricV40?.[0] ?? m?.cvssMetricV2?.[0];
    const score = metric?.cvssData.baseScore;
    out.push({
      id: cve.id,
      aliases: [],
      summary: (cve.descriptions.find((d) => d.lang === "en")?.value ?? "").replace(/\s+/g, " ").slice(0, 220),
      severity: severityOf(score),
      cvss: score,
      affects: `${t.name} ${t.version}`,
      ...(verdict.match && verdict.fixedIn ? { fixedIn: verdict.fixedIn } : {}),
      kev: false,
      url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      ...(unbounded ? { confidence: "low" as const } : {}),
    });
  }
  return out;
}

/*
 * Sem chave o NVD aceita ~5 requisições a cada 30 s (com chave, 50). Cada chamada reserva um horário
 * espaçado; se a fila passar de NVD_MAX_WAIT_MS (vários scans ao mesmo tempo), desiste e a tecnologia
 * aparece como "não consultada", em vez de prender o scan além do maxDuration.
 */
const NVD_GAP_MS = process.env.NVD_API_KEY ? 700 : 6500;
const NVD_MAX_WAIT_MS = 15_000;
let nvdNext = 0;

async function queryNvd(t: DetectedTech, signal?: AbortSignal): Promise<Vulnerability[] | null> {
  const now = Date.now();
  const at = Math.max(now, nvdNext);
  if (at - now > NVD_MAX_WAIT_MS) return null;
  nvdNext = at + NVD_GAP_MS;
  if (!(await sleep(at - now, signal))) return null;

  const cpe = `cpe:2.3:a:${t.cpe}:${t.version}:*:*:*:*:*:*:*`;
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=${encodeURIComponent(cpe)}&resultsPerPage=500&noRejected`;
  try {
    const headers: Record<string, string> = {};
    if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
    const r = await fetch(url, { headers, signal: withTimeout(12000, signal) });
    if (!r.ok) return null;
    const j = (await r.json()) as { vulnerabilities?: NvdItem[] };
    return nvdToVulns(j.vulnerabilities ?? [], t);
  } catch {
    return null;
  }
}

/* ---------------- agregação ---------------- */

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export async function lookupVulns(
  techs: DetectedTech[],
  signal?: AbortSignal,
): Promise<{
  vulns: Vulnerability[];
  totals: VulnTotals;
  unavailable: string[];
  lowConfidence: Vulnerability[];
  coverage?: VulnCoverage;
}> {
  const index = wpIndex();
  const hasWp = techs.some((t) => t.wp);
  const coverage: VulnCoverage | undefined = hasWp
    ? index
      ? { wordpress: "wordfence", updated: index.updated }
      : { wordpress: "nvd" }
    : undefined;

  // WordPress com índice: consulta local, sem rede e sem entrar no limite de consultas externas
  const local = index ? techs.filter((t) => t.version && t.wp) : [];
  const remote = techs.filter((t) => t.version && !local.includes(t) && (t.npm || t.cpe)).slice(0, 8);
  const targets = [...local, ...remote];
  const [kev, ...lists] = await Promise.all([
    getKev(),
    ...local.map((t) => Promise.resolve(lookupWp(index!, t.wp!.kind, t.wp!.slug, t.version!, t.name))),
    ...remote.map((t) =>
      t.npm
        ? cached(`npm:${t.npm}@${t.version}`, () => queryOsv(t, signal))
        : cached(`cpe:${t.cpe}:${t.version}`, () => queryNvd(t, signal)),
    ),
  ]);

  const out: Vulnerability[] = [];
  const totals: VulnTotals = { total: 0, kev: 0, critical: 0, high: 0, medium: 0, low: 0 };
  const unavailable: string[] = [];
  const lowConfidence: Vulnerability[] = [];
  for (const [i, all] of lists.entries()) {
    const list = all?.filter((v) => v.confidence !== "low");
    const low = all?.filter((v) => v.confidence === "low") ?? [];
    if (low.length) {
      // auditoria: quantas CVEs "todas as versões" o NVD devolveu e foram postas de lado
      console.info(`[vulns] ${targets[i].name} ${targets[i].version}: ${plural(low.length, "CVE")} sem faixa de versão (baixa confiança): ${low.map((v) => v.id).join(", ")}`);
      lowConfidence.push(...low.map((v) => ({ ...v, kev: !!kev && [v.id, ...v.aliases].some((id) => kev.byId.has(id)) })));
    }
    if (!list) {
      unavailable.push(`${targets[i].name} ${targets[i].version}`);
      continue;
    }
    const marked = list.map((v) => ({
      ...v,
      kev: !!kev && [v.id, ...v.aliases].some((id) => kev.byId.has(id)),
    }));
    for (const v of marked) {
      totals.total++;
      totals[v.severity]++;
      if (v.kev) totals.kev++;
    }
    marked.sort((a, b) => Number(b.kev) - Number(a.kev) || RANK[a.severity] - RANK[b.severity] || (b.cvss ?? 0) - (a.cvss ?? 0));
    out.push(...marked.slice(0, MAX_PER_TECH));
  }
  if (lowConfidence.length) totals.lowConfidence = lowConfidence.length;
  return { vulns: out, totals, unavailable, lowConfidence: lowConfidence.slice(0, 20), coverage };
}

export function vulnChecks(
  vulns: Vulnerability[],
  totals: VulnTotals,
  techs: DetectedTech[],
  unavailable: string[] = [],
  coverage?: VulnCoverage,
): SecurityCheck[] {
  // só o que de fato foi consultado: plugins/temas de WordPress só entram com o índice da Wordfence
  const versioned = techs.filter((t) => t.version && (t.npm || t.cpe || (t.wp && coverage?.wordpress === "wordfence")));
  if (versioned.length === 0) {
    return [
      check(
        "vulns", "vulns", "Vulnerabilidades conhecidas (CVE)", 0, "info",
        techs.length
          ? "Nenhuma versão de software exposta para cruzar com bancos de CVE"
          : "Nenhuma tecnologia identificada",
      ),
    ];
  }
  const low = totals.lowConfidence
    ? ` · ${plural(totals.lowConfidence, "CVE")} sem faixa de versão no NVD (baixa confiança, fora da nota)`
    : "";
  const missing =
    (unavailable.length ? ` · não consultado (bancos de CVE indisponíveis): ${unavailable.join(", ")}` : "") +
    low +
    (coverage ? ` · ${coverageNote(coverage)}` : "");
  if (vulns.length === 0 && unavailable.length === versioned.length) {
    return [
      check(
        "vulns", "vulns", "Vulnerabilidades conhecidas (CVE)", 0, "info",
        `Bancos de CVE indisponíveis para ${unavailable.join(", ")}. Escaneie de novo em alguns minutos`,
      ),
    ];
  }
  if (vulns.length === 0) {
    const checked = versioned.map((t) => `${t.name} ${t.version}`).filter((n) => !unavailable.includes(n));
    return [
      check(
        "vulns", "vulns", "Vulnerabilidades conhecidas (CVE)", 10, "pass",
        `Nenhuma CVE para ${checked.join(", ")}${missing}`,
        undefined,
        "inferred", // "nenhuma CVE" também é dedução pela versão anunciada
      ),
    ];
  }

  const note = bannerVulns(techs, vulns)
    ? " · versões do banner do servidor podem ter correção via backport da distribuição"
    : "";
  const kev = vulns.filter((v) => v.kev);
  const out: SecurityCheck[] = [];

  if (kev.length) {
    // KEV só limita a nota se a versão afetada foi corroborada por mais de uma fonte (ver scoring.ts)
    const proven = kev
      .map((v) => techs.find((t) => `${t.name} ${t.version}` === v.affects))
      .filter((t): t is DetectedTech => !!t && corroborated(t));
    const evidence = proven.length
      ? ` · versão confirmada por ${proven[0].versionSources!.join(" + ")}`
      : " · versão inferida de uma única fonte: confirme antes de tratar como explorável";
    out.push(
      check(
        "vulns-kev", "vulns", "CVE explorada ativamente (CISA KEV)", 15, "fail",
        `${[...new Set(kev.map((v) => v.id))].slice(0, 4).join(", ")} em ${[...new Set(kev.map((v) => v.affects))].join(", ")}${evidence}${note}`,
        proven.length ? 40 : undefined,
        proven.length ? "confirmed" : "inferred",
      ),
    );
  }
  const crit = totals.critical;
  const high = totals.high;
  const rest = totals.medium + totals.low;
  out.push(
    check(
      "vulns", "vulns", "Vulnerabilidades conhecidas (CVE)", 10,
      crit || high ? "fail" : "warn",
      [crit && plural(crit, "crítica"), high && plural(high, "alta"), rest && `${rest} ${word(rest, "média ou baixa", "médias ou baixas")}`].filter(Boolean).join(" · ") +
        ` em ${[...new Set(vulns.map((v) => v.affects))].join(", ")}${note}${missing}`,
      undefined,
      "inferred", // deduzida da versão anunciada: pesa na média, não limita a nota
    ),
  );
  return out;
}

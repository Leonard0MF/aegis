/**
 * Índice reduzido de vulnerabilidades de WordPress (core, plugins e temas) gerado a partir do feed da
 * Wordfence Intelligence. O feed completo tem mais de 100 MB e NÃO é baixado em runtime nem no build:
 * a GitHub Action `.github/workflows/wp-index.yml` roda `scripts/build-wp-index.mts` uma vez por dia,
 * reduz o feed com `reduceFeed` e commita `data/wp-index.json`. O scanner só lê esse arquivo.
 *
 * Este módulo não tem imports de runtime: o script roda direto no Node (type stripping).
 */

/** [from, fromInclusive, to, toInclusive]; "*" = sem limite */
export type WpRange = [string, 0 | 1, string, 0 | 1];

export interface WpIndexEntry {
  /** id da Wordfence (UUID) */
  id: string;
  cve?: string;
  /** título curto */
  t: string;
  /** CVSS base */
  s?: number;
  /** faixas afetadas */
  r: WpRange[];
  /** primeira versão corrigida, se houver */
  p?: string;
}

export interface WpIndex {
  source: "Wordfence Intelligence";
  feed: string;
  /** maior data published/updated do feed (não a hora da geração: assim o arquivo só muda se os dados mudarem) */
  updated: string | null;
  records: number;
  core: WpIndexEntry[];
  plugins: Record<string, WpIndexEntry[]>;
  themes: Record<string, WpIndexEntry[]>;
}

export const EMPTY_INDEX: WpIndex = { source: "Wordfence Intelligence", feed: "scanner", updated: null, records: 0, core: [], plugins: {}, themes: {} };

/* ---- formato do feed (o que o AEGIS usa; o resto é ignorado) ---- */

interface FeedRange {
  from_version?: string;
  from_inclusive?: boolean;
  to_version?: string;
  to_inclusive?: boolean;
}
interface FeedSoftware {
  type?: string;
  slug?: string;
  affected_versions?: Record<string, FeedRange>;
  patched_versions?: string[];
}
interface FeedRecord {
  id?: string;
  title?: string;
  informational?: boolean;
  cve?: string | null;
  cvss?: { score?: number | string | null } | null;
  software?: FeedSoftware[];
  published?: string | null;
  updated?: string | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const SLUG = /^[a-z0-9][a-z0-9._-]{0,99}$/;

export class FeedShapeError extends Error {}

/**
 * Reduz o feed (objeto indexado por id, ou array) ao índice. Falha com FeedShapeError se o formato não for
 * o esperado: a Action então não commita nada e o último índice bom continua valendo.
 */
export function reduceFeed(feed: unknown, feedName = "scanner"): WpIndex {
  const records = Array.isArray(feed) ? feed : isObj(feed) ? Object.values(feed) : null;
  if (!records) throw new FeedShapeError("feed não é objeto nem array");

  const core: WpIndexEntry[] = [];
  const plugins: Record<string, WpIndexEntry[]> = {};
  const themes: Record<string, WpIndexEntry[]> = {};
  let parsed = 0;
  let used = 0;
  let updated: string | null = null;

  for (const item of records as unknown[]) {
    if (!isObj(item)) continue;
    const raw = item as FeedRecord;
    if (typeof raw.id !== "string" || !Array.isArray(raw.software)) continue;
    parsed++;
    for (const d of [raw.updated, raw.published]) if (typeof d === "string" && (!updated || d > updated)) updated = d;
    if (raw.informational) continue;

    const score = Number(raw.cvss?.score);
    const base = {
      id: raw.id,
      ...(typeof raw.cve === "string" && /^CVE-\d{4}-\d+$/.test(raw.cve) ? { cve: raw.cve } : {}),
      t: String(raw.title ?? "").replace(/\s+/g, " ").trim().slice(0, 140),
      ...(Number.isFinite(score) && score > 0 ? { s: score } : {}),
    };

    for (const swItem of raw.software as unknown[]) {
      if (!isObj(swItem)) continue;
      const sw = swItem as FeedSoftware;
      if (!isObj(sw.affected_versions)) continue;
      const r: WpRange[] = (Object.values(sw.affected_versions) as unknown[])
        .filter(isObj)
        .map((x): WpRange => {
          const v = x as FeedRange;
          return [v.from_version || "*", v.from_inclusive === false ? 0 : 1, v.to_version || "*", v.to_inclusive === false ? 0 : 1];
        });
      if (r.length === 0) continue;
      const patched = Array.isArray(sw.patched_versions) ? sw.patched_versions.find((x) => typeof x === "string") : undefined;
      const entry: WpIndexEntry = { ...base, r, ...(patched ? { p: patched } : {}) };

      const slug = String(sw.slug ?? "").toLowerCase();
      if (sw.type === "core") core.push(entry);
      else if ((sw.type === "plugin" || sw.type === "theme") && SLUG.test(slug)) {
        const bucket = sw.type === "plugin" ? plugins : themes;
        (bucket[slug] ??= []).push(entry);
      } else continue;
      used++;
    }
  }

  if (parsed === 0 || parsed < records.length * 0.9) {
    throw new FeedShapeError(`só ${parsed} de ${records.length} registros no formato esperado`);
  }
  if (used === 0) throw new FeedShapeError("nenhuma vulnerabilidade de core/plugin/tema reconhecida");

  // ordem determinística: o diff no git mostra só o que mudou
  const byId = (a: WpIndexEntry, b: WpIndexEntry) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const sorted = (m: Record<string, WpIndexEntry[]>) =>
    Object.fromEntries(Object.keys(m).sort().map((k) => [k, m[k].sort(byId)]));

  return { source: "Wordfence Intelligence", feed: feedName, updated, records: parsed, core: core.sort(byId), plugins: sorted(plugins), themes: sorted(themes) };
}

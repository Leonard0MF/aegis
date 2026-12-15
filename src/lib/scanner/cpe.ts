import { compareVersions } from "./version";

/** Formato das `configurations` de uma CVE na API 2.0 do NVD */
export interface NvdCpeMatch {
  vulnerable: boolean;
  criteria: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}
export interface NvdNode {
  operator?: "OR" | "AND";
  negate?: boolean;
  cpeMatch?: NvdCpeMatch[];
}
export interface NvdConfiguration {
  operator?: "OR" | "AND";
  negate?: boolean;
  nodes: NvdNode[];
}

export type CpeVerdict =
  /** a versão está dentro de uma faixa (ou é a versão exata) marcada como vulnerável */
  | { match: true; fixedIn?: string }
  /** nada casa: CVE de outra versão, de outro produto, ou o produto só aparece como plataforma */
  | { match: false; reason: "out-of-range" | "not-vulnerable" | "no-product" | "unbounded" };

const ANY = new Set(["*", "-", ""]);

/** Campos do CPE 2.3 (separados por ":" sem escape) */
function fields(criteria: string): string[] {
  return criteria.split(/(?<!\\):/);
}

/** versão do produto dentro deste cpeMatch? `null` = faixa aberta (CPE "*" sem limites) */
function inRange(m: NvdCpeMatch, version: string): boolean | null {
  const f = fields(m.criteria);
  const cpeVersion = f[5] ?? "*";
  const update = f[6] ?? "*";
  const bounded = m.versionStartIncluding ?? m.versionStartExcluding ?? m.versionEndIncluding ?? m.versionEndExcluding;

  if (!ANY.has(cpeVersion)) {
    // versão fixa no CPE: compara exata. "0.71:beta" é o pré-lançamento 0.71-beta, não a 0.71
    const exact = ANY.has(update) ? cpeVersion : `${cpeVersion}-${update}`;
    return compareVersions(version, exact) === 0;
  }
  if (!bounded) return cpeVersion === "-" ? false : null;

  if (m.versionStartIncluding && compareVersions(version, m.versionStartIncluding) < 0) return false;
  if (m.versionStartExcluding && compareVersions(version, m.versionStartExcluding) <= 0) return false;
  if (m.versionEndIncluding && compareVersions(version, m.versionEndIncluding) > 0) return false;
  if (m.versionEndExcluding && compareVersions(version, m.versionEndExcluding) >= 0) return false;
  return true;
}

/**
 * A CVE afeta `product` (vendor:product, ex.: "wordpress:wordpress") na `version` dada?
 *
 * Regras:
 *  - só conta cpeMatch com `vulnerable === true`. Em configurações AND ("plugin X rodando em WordPress"),
 *    o CPE da plataforma vem com `vulnerable: false` e por isso NÃO torna o core vulnerável;
 *  - respeita versionStart/End Including/Excluding;
 *  - CPE com versão fixa (não "*" nem "-") casa só com a versão exata;
 *  - CPE "*" sem nenhum limite ("todas as versões") é tratado como sem faixa conhecida e não casa:
 *    é o padrão de registros antigos e incompletos do NVD e gerava centenas de falsos positivos;
 *  - nós com `negate` são ignorados (não dá para avaliar a negação sem conhecer o resto do sistema).
 */
export function matchCve(configurations: NvdConfiguration[] | undefined, product: string, version: string): CpeVerdict {
  const prefix = `cpe:2.3:a:${product}:`.toLowerCase();
  let seenProduct = false;
  let seenVulnerable = false;
  let unbounded = false;

  for (const conf of configurations ?? []) {
    if (conf.negate) continue;
    for (const node of conf.nodes) {
      if (node.negate) continue;
      for (const m of node.cpeMatch ?? []) {
        if (!m.criteria.toLowerCase().startsWith(prefix)) continue;
        seenProduct = true;
        if (m.vulnerable !== true) continue;
        seenVulnerable = true;
        const hit = inRange(m, version);
        if (hit === null) unbounded = true;
        else if (hit) return { match: true, fixedIn: m.versionEndExcluding };
      }
    }
  }
  if (!seenProduct) return { match: false, reason: "no-product" };
  if (!seenVulnerable) return { match: false, reason: "not-vulnerable" };
  return { match: false, reason: unbounded ? "unbounded" : "out-of-range" };
}

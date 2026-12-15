import fs from "node:fs";
import path from "node:path";
import type { Vulnerability } from "@/types/scan";
import { compareVersions } from "./version";
import type { WpIndex, WpIndexEntry, WpRange } from "./wpindex";

export type WpKind = "core" | "plugin" | "theme";

/**
 * Lê data/wp-index.json uma vez por instância. O arquivo vai no bundle da função
 * (outputFileTracingIncludes em next.config.ts); não há download em runtime.
 * null = sem índice (Action ainda não rodou ou sem chave da Wordfence): o core cai no NVD.
 */
let loaded: WpIndex | null | undefined;
export function wpIndex(): WpIndex | null {
  if (loaded !== undefined) return loaded;
  try {
    const j = JSON.parse(fs.readFileSync(path.join(process.cwd(), "data", "wp-index.json"), "utf8")) as WpIndex;
    loaded = j.records > 0 ? j : null;
  } catch {
    loaded = null;
  }
  return loaded;
}

function inRange([from, fi, to, ti]: WpRange, v: string): boolean {
  if (from !== "*") {
    const c = compareVersions(v, from);
    if (c < 0 || (c === 0 && !fi)) return false;
  }
  if (to !== "*") {
    const c = compareVersions(v, to);
    if (c > 0 || (c === 0 && !ti)) return false;
  }
  return true;
}

const severityOf = (s?: number): Vulnerability["severity"] =>
  s === undefined ? "medium" : s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : "low";

/** Vulnerabilidades do índice que afetam `slug` na `version` (core usa slug "wordpress"). */
export function lookupWp(index: WpIndex, kind: WpKind, slug: string, version: string, name: string): Vulnerability[] {
  const list: WpIndexEntry[] =
    kind === "core" ? index.core : ((kind === "plugin" ? index.plugins : index.themes)[slug.toLowerCase()] ?? []);
  const out: Vulnerability[] = [];
  const seen = new Set<string>();
  for (const e of list) {
    if (!e.r.some((r) => inRange(r, version))) continue;
    const id = e.cve ?? `WF-${e.id.slice(0, 8)}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      id,
      aliases: e.cve ? [`WF-${e.id.slice(0, 8)}`] : [],
      summary: e.t,
      severity: severityOf(e.s),
      cvss: e.s,
      affects: `${name} ${version}`,
      ...(e.p ? { fixedIn: e.p } : {}),
      kev: false,
      url: `https://www.wordfence.com/threat-intel/vulnerabilities/id/${e.id}`,
    });
  }
  return out;
}

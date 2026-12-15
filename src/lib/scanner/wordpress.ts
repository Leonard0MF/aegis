import type { SecurityCheck, Technology } from "@/types/scan";
import { check } from "./checks";
import { request } from "./http";
import { withVersionSources, type DetectedTech } from "./tech";

/*
 * Checagens passivas de WordPress. Só GET em URLs públicas e documentadas do próprio WordPress, uma vez
 * cada, e só quando o WordPress já foi detectado na página. Sem wordlist, sem força bruta, sem POST.
 */

const TIMEOUT_MS = 6000;

/**
 * Raiz do WordPress no site (pode estar em subpasta, ex.: /blog/), a partir dos próprios assets da página.
 * Só aceita o mesmo host da página: nunca segue para outro domínio.
 */
export function wpRoot(html: string, pageUrl: string): URL {
  const page = new URL(pageUrl);
  const re = /(?:https?:)?(?:\/\/([a-z0-9.-]+(?::\d+)?))?(\/[^"'\s<>]{0,200}?)?\/wp-(?:content|includes)\//gi;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = re.exec(html)) && n++ < 50) {
    const host = m[1]?.toLowerCase();
    if (host && host !== page.host.toLowerCase()) continue; // asset de CDN ou outro site
    const path = (m[2] ?? "").replace(/\/+$/, "");
    if (/[?#]/.test(path)) continue;
    return new URL(`${path}/`, page.origin);
  }
  return new URL("/", page.origin);
}

/** "Version 6.9.4" no readme.html (versões antigas do WordPress publicavam isso) */
export const readmeVersion = (body: string) =>
  /<title>\s*WordPress/i.test(body) ? /\bVersion\s+(\d+\.\d+(?:\.\d+)?)/i.exec(body)?.[1] : undefined;

/** <generator>https://wordpress.org/?v=6.9.4</generator> no feed RSS */
export const feedVersion = (body: string) => /<generator>\s*https?:\/\/wordpress\.org\/\?v=(\d+\.\d+(?:\.\d+)?)/i.exec(body)?.[1];

export interface WpVersionProbe {
  readme: { exposed: boolean; version?: string };
  feed?: string;
}

/** Fontes de versão fora da página inicial: readme.html e feed RSS. */
export async function probeWpVersion(root: URL, signal?: AbortSignal): Promise<WpVersionProbe> {
  const [readme, feed] = await Promise.all([
    request(new URL("readme.html", root), { maxBody: 16 * 1024, timeoutMs: TIMEOUT_MS, signal }),
    request(new URL("feed/", root), { maxBody: 32 * 1024, timeoutMs: TIMEOUT_MS, signal }),
  ]);
  const readmeOk = readme?.status === 200 && /<title>\s*WordPress/i.test(readme.body);
  return {
    readme: { exposed: readmeOk, version: readmeOk ? readmeVersion(readme!.body) : undefined },
    feed: feed?.status === 200 ? feedVersion(feed.body) : undefined,
  };
}

/** Acrescenta as fontes do readme.html e do feed à detecção do WordPress. */
export function mergeWpVersion(techs: DetectedTech[], probe: WpVersionProbe, root: URL): DetectedTech[] {
  const path = root.pathname === "/" ? "" : root.pathname.replace(/\/$/, "");
  const sources = [
    ...(probe.readme.version ? [{ source: `${path}/readme.html`, version: probe.readme.version }] : []),
    ...(probe.feed ? [{ source: `feed RSS (${path}/feed/)`, version: probe.feed }] : []),
  ];
  return techs.map((t) => (t.name === "WordPress" ? withVersionSources(t, sources) : t));
}

/**
 * Exposição da versão do CMS: severidade baixa. Não é falha por si, mas entrega a um atacante a lista
 * exata de CVEs para testar. Aponta de onde a versão vazou.
 */
export function cmsVersionCheck(tech: Technology[]): SecurityCheck | null {
  const cms = tech.find((t) => t.category === "cms");
  if (!cms) return null;
  if (!cms.version) {
    return check("cms-version", "cms", "Exposição da versão do CMS", 2, "pass", `${cms.name} detectado, mas a versão não aparece nas fontes públicas verificadas`);
  }
  const where = cms.versionSources?.length ? cms.versionSources : [cms.evidence];
  return check(
    "cms-version", "cms", "Exposição da versão do CMS", 2, "warn",
    `${cms.name} ${cms.version} visível em: ${where.join(", ")}`,
  );
}

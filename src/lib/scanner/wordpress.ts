import type { SecurityCheck, Technology, WpComponent, WpInfo } from "@/types/scan";
import { check } from "./checks";
import { request, type RawResponse } from "./http";
import { pool } from "./pool";
import { withVersionSources, type DetectedTech } from "./tech";
import { checkOwnership } from "./verify";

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

/* ---------------- plugins e temas pelo HTML ---------------- */

const MAX_PLUGINS = 40;
const MAX_THEMES = 10;

/**
 * Plugins e temas citados nos assets da página (/wp-content/plugins/<slug>/…?ver=X). A versão é a mais
 * frequente entre os assets do slug; descarta ?ver= igual à do core (o WordPress põe a versão do core
 * quando o plugin não informa a dele) e carimbos de data/hora.
 */
export function wpComponents(html: string, coreVersion?: string): { plugins: WpComponent[]; themes: WpComponent[] } {
  const seen = { plugins: new Map<string, Map<string, number>>(), themes: new Map<string, Map<string, number>>() };
  const re = /\/wp-content\/(plugins|themes)\/([a-z0-9][a-z0-9._-]{0,99})\/([^"'\s<>)]{0,300})/gi;
  let m: RegExpExecArray | null;
  let n = 0;
  while ((m = re.exec(html)) && n++ < 1000) {
    const kind = m[1].toLowerCase() as "plugins" | "themes";
    const slug = m[2].toLowerCase();
    const votes = seen[kind].get(slug) ?? new Map<string, number>();
    seen[kind].set(slug, votes);
    const ver = /[?&](?:amp;)?ver=(\d[0-9a-z._-]{0,30})/i.exec(m[3])?.[1];
    if (ver && ver !== coreVersion && !/^\d{8,}$/.test(ver) && /^\d+(\.\d+)+/.test(ver)) votes.set(ver, (votes.get(ver) ?? 0) + 1);
  }
  const list = (map: Map<string, Map<string, number>>, max: number): WpComponent[] =>
    [...map.entries()].slice(0, max).map(([slug, votes]) => {
      const version = [...votes.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
      return version ? { slug, version } : { slug };
    });
  return { plugins: list(seen.plugins, MAX_PLUGINS), themes: list(seen.themes, MAX_THEMES) };
}

/** Plugins/temas com versão viram tecnologias para cruzar com o índice da Wordfence. */
export function componentTechs(info: Pick<WpInfo, "plugins" | "themes">): DetectedTech[] {
  const one = (c: WpComponent, kind: "plugin" | "theme"): DetectedTech => ({
    name: `${c.slug} (${kind === "plugin" ? "plugin" : "tema"})`,
    ...(c.version ? { version: c.version, versionSources: ["?ver= dos assets"] } : {}),
    category: kind,
    evidence: `/wp-content/${kind}s/${c.slug}/`,
    wp: { kind, slug: c.slug },
  });
  return [...info.plugins.map((c) => one(c, "plugin")), ...info.themes.map((c) => one(c, "theme"))];
}

/* ---------------- exposições ---------------- */

const notHtml = (r: RawResponse) => !/^\s*<(!doctype|html|head|body)/i.test(r.body);

/** login mascarado para domínio não verificado: "admin" → "ad***" */
export const maskLogin = (s: string) => `${s.slice(0, 2)}***`;

/** Slugs de usuário na resposta de /wp-json/wp/v2/users (só o campo slug; nada mais é guardado). */
export function restUsers(r: RawResponse | null): { logins: string[]; total?: number } | null {
  if (r?.status !== 200 || !notHtml(r)) return null;
  try {
    const j = JSON.parse(r.body) as unknown;
    if (!Array.isArray(j)) return null;
    const logins = j
      .map((u) => (typeof u === "object" && u && typeof (u as { slug?: unknown }).slug === "string" ? (u as { slug: string }).slug : null))
      .filter((x): x is string => !!x && x.length <= 60);
    if (logins.length === 0) return null;
    const total = Number(r.headers.get("x-wp-total"));
    return { logins, ...(Number.isFinite(total) && total > 0 ? { total } : {}) };
  } catch {
    return null;
  }
}

/** /?author=1 redireciona para /author/<slug>/ quando a enumeração por autor está aberta. */
export function authorRedirect(r: RawResponse | null): string | null {
  if (!r || r.status < 300 || r.status >= 400) return null;
  const loc = r.headers.get("location") ?? "";
  const slug = /\/author\/([^/?#]{1,60})\/?/i.exec(loc)?.[1];
  if (!slug) return null;
  try {
    return decodeURIComponent(slug);
  } catch {
    return slug;
  }
}

/**
 * Uma requisição GET para cada URL pública e documentada do WordPress, no máximo 3 por vez.
 * `readme` vem de probeWpVersion (já lido).
 */
export async function probeWordPress(
  domain: string,
  root: URL,
  html: string,
  coreVersion: string | undefined,
  readme: boolean,
  signal?: AbortSignal,
): Promise<WpInfo> {
  const get = (path: string, maxBody: number) => () => request(new URL(path, root), { maxBody, timeoutMs: TIMEOUT_MS, signal });
  const [users, author, xmlrpc, license, debugLog, uploads] = await pool(
    [
      get("wp-json/wp/v2/users", 64 * 1024),
      get("?author=1", 0),
      get("xmlrpc.php", 1024),
      get("license.txt", 2048),
      get("wp-content/debug.log", 8192),
      get("wp-content/uploads/", 8192),
    ],
    3,
    (fn) => fn(),
  );

  const rest = restUsers(users);
  const byAuthor = authorRedirect(author);
  const all = [...new Set([...(rest?.logins ?? []), ...(byAuthor ? [byAuthor] : [])])];
  const exposed = [...(rest ? (["rest"] as const) : []), ...(byAuthor ? (["author"] as const) : [])];
  // logins completos só para quem provou ser dono do domínio; o resto recebe só a contagem e o início
  const verified = all.length ? (await checkOwnership(domain)).verified : false;

  return {
    root: root.href,
    ...wpComponents(html, coreVersion),
    users: {
      exposed,
      count: Math.max(rest?.total ?? 0, all.length),
      logins: verified ? all : all.map(maskLogin),
      masked: !verified,
    },
    xmlrpc: !!xmlrpc && /XML-RPC server accepts POST requests only/i.test(xmlrpc.body),
    readme,
    license: license?.status === 200 && /WordPress\s*-\s*Web publishing software/i.test(license.body),
    debugLog: debugLog?.status === 200 && notHtml(debugLog) && /PHP (Notice|Warning|Fatal error|Deprecated|Parse error)/.test(debugLog.body),
    uploadsListing: uploads?.status === 200 && /<title>\s*Index of \//i.test(uploads.body),
  };
}

export function wpChecks(w: WpInfo): SecurityCheck[] {
  const path = new URL(w.root).pathname.replace(/\/$/, "");
  const out: SecurityCheck[] = [];
  const u = w.users;
  const via = u.exposed.map((e) => (e === "rest" ? `${path}/wp-json/wp/v2/users` : `${path}/?author=1 (redireciona para /author/<login>/)`));
  out.push(
    check(
      "wp-users", "cms", "Enumeração de usuários do WordPress", 4,
      u.exposed.length ? "warn" : "pass",
      u.exposed.length
        ? `Exposta via ${via.join(" e ")}: ${u.count} ${u.count === 1 ? "usuário" : "usuários"} (${u.logins.slice(0, 5).join(", ")}${u.logins.length > 5 ? "…" : ""})` +
            (u.masked ? ". Logins mascarados: verifique a propriedade do domínio para vê-los completos" : "")
        : "API REST de usuários e /?author=1 não revelam logins",
    ),
    check(
      "wp-xmlrpc", "cms", "xmlrpc.php acessível", 2,
      w.xmlrpc ? "warn" : "pass",
      w.xmlrpc ? `${path}/xmlrpc.php responde (aceita chamadas XML-RPC)` : "xmlrpc.php bloqueado ou desativado",
    ),
    check(
      "wp-debug-log", "cms", "Log de depuração exposto", 6,
      w.debugLog ? "fail" : "pass",
      w.debugLog
        ? `${path}/wp-content/debug.log público, com mensagens de erro do PHP (caminhos do servidor e detalhes internos)`
        : "wp-content/debug.log não está acessível",
      w.debugLog ? 50 : undefined,
      w.debugLog ? "confirmed" : undefined, // conteúdo validado: linhas de erro do PHP
    ),
    check(
      "wp-uploads-listing", "cms", "Listagem de diretório em uploads", 3,
      w.uploadsListing ? "warn" : "pass",
      w.uploadsListing ? `${path}/wp-content/uploads/ lista todos os arquivos enviados` : "Listagem de /wp-content/uploads/ desativada",
    ),
  );
  const files = [w.readme && `${path}/readme.html`, w.license && `${path}/license.txt`].filter(Boolean);
  out.push(
    check(
      "wp-default-files", "cms", "Arquivos padrão do WordPress", 1,
      files.length ? "warn" : "pass",
      files.length ? `Acessíveis: ${files.join(", ")} (confirmam que o site é WordPress)` : "readme.html e license.txt bloqueados",
    ),
  );
  if (w.plugins.length || w.themes.length) {
    const fmt = (c: WpComponent) => (c.version ? `${c.slug} ${c.version}` : c.slug);
    out.push(
      check(
        "wp-components", "cms", "Plugins e temas detectados", 0, "info",
        [w.plugins.length && `Plugins: ${w.plugins.map(fmt).join(", ")}`, w.themes.length && `Temas: ${w.themes.map(fmt).join(", ")}`]
          .filter(Boolean)
          .join(" · ") + " (pelos assets da página; versões pelo ?ver=)",
      ),
    );
  }
  return out;
}

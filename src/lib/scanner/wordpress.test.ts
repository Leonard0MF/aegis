import { describe, expect, it } from "vitest";
import { detectTech } from "./tech";
import type { WpInfo } from "@/types/scan";
import type { RawResponse } from "./http";
import {
  authorRedirect, cmsVersionCheck, componentTechs, feedVersion, maskLogin, mergeWpVersion, readmeVersion, restUsers,
  wpChecks, wpComponents, wpRoot,
} from "./wordpress";

const html = `<html><head>
<meta name="generator" content="WordPress 6.9.4" />
<link rel='stylesheet' href='https://exemplo.com.br/wp-includes/css/dist/block-library/style.min.css?ver=6.9.4' />
<script src="https://exemplo.com.br/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
<script src="https://exemplo.com.br/wp-includes/js/wp-emoji-release.min.js?ver=6.9.4"></script>
<link rel='stylesheet' href='https://exemplo.com.br/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.25.0' />
</head></html>`;

describe("versão do WordPress e de onde ela vazou", () => {
  it("meta generator e ?ver= de /wp-includes/ concordam", () => {
    const wp = detectTech(null, html).find((t) => t.name === "WordPress")!;
    expect(wp.version).toBe("6.9.4");
    expect(wp.versionSources).toEqual(["meta generator", "?ver= em /wp-includes/"]);
  });

  it("sem meta generator, a versão vem do ?ver= mais frequente em /wp-includes/", () => {
    const wp = detectTech(null, html.replace(/<meta[^>]+>/, "")).find((t) => t.name === "WordPress")!;
    expect(wp.version).toBe("6.9.4");
    expect(wp.versionSources).toEqual(["?ver= em /wp-includes/"]);
  });

  it("readme.html e feed RSS entram como fontes", () => {
    expect(readmeVersion("<title>WordPress &rsaquo; ReadMe</title><br /> Version 4.9.8")).toBe("4.9.8");
    expect(readmeVersion("<title>Outra coisa</title> Version 1.0")).toBeUndefined();
    expect(feedVersion("<generator>https://wordpress.org/?v=6.9.4</generator>")).toBe("6.9.4");
    const techs = mergeWpVersion(detectTech(null, html), { readme: { exposed: true }, feed: "6.9.4" }, new URL("https://exemplo.com.br/"));
    expect(techs.find((t) => t.name === "WordPress")!.versionSources).toEqual(["meta generator", "?ver= em /wp-includes/", "feed RSS (/feed/)"]);
  });

  it("check aponta todas as fontes, severidade baixa (warn, peso 2)", () => {
    const techs = mergeWpVersion(detectTech(null, html), { readme: { exposed: false }, feed: "6.9.4" }, new URL("https://exemplo.com.br/"));
    const c = cmsVersionCheck(techs)!;
    expect(c).toMatchObject({ id: "cms-version", category: "cms", status: "warn", weight: 2 });
    expect(c.detail).toBe("WordPress 6.9.4 visível em: meta generator, ?ver= em /wp-includes/, feed RSS (/feed/)");
  });

  it("sem CMS, nenhum check", () => {
    expect(cmsVersionCheck([])).toBeNull();
  });
});

describe("wpRoot", () => {
  it("raiz do site ou subpasta, nunca outro host", () => {
    expect(wpRoot(html, "https://exemplo.com.br/").href).toBe("https://exemplo.com.br/");
    expect(wpRoot(`<link href="/blog/wp-content/themes/x/style.css">`, "https://exemplo.com.br/blog/").href).toBe("https://exemplo.com.br/blog/");
    expect(wpRoot(`<img src="https://cdn.outro.com/wp-content/uploads/a.png">`, "https://exemplo.com.br/").href).toBe("https://exemplo.com.br/");
  });
});


const res = (status: number, body = "", headers: Record<string, string> = {}): RawResponse => ({
  status, body, headers: new Headers(headers), head: Buffer.from(body.slice(0, 16)),
});

describe("plugins e temas pelo HTML", () => {
  const page = `
    <link href="/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.25.0">
    <script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.25.0"></script>
    <script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=6.9.4"></script>
    <script src="/wp-content/plugins/cache-x/a.js?ver=1712345678"></script>
    <link href="https://exemplo.com.br/wp-content/themes/astra/style.min.css?ver=4.8.1">`;
  it("lê slug e versão do ?ver=, ignorando a versão do core e carimbos de tempo", () => {
    expect(wpComponents(page, "6.9.4")).toEqual({
      plugins: [{ slug: "elementor", version: "3.25.0" }, { slug: "contact-form-7" }, { slug: "cache-x" }],
      themes: [{ slug: "astra", version: "4.8.1" }],
    });
  });
  it("vira tecnologia com slug para o índice da Wordfence", () => {
    const [t] = componentTechs({ plugins: [{ slug: "elementor", version: "3.25.0" }], themes: [] });
    expect(t).toMatchObject({ category: "plugin", version: "3.25.0", wp: { kind: "plugin", slug: "elementor" } });
  });
});

describe("enumeração de usuários", () => {
  it("API REST: guarda só o slug e o total do X-WP-Total", () => {
    const body = JSON.stringify([{ id: 1, name: "Admin", slug: "admin" }, { id: 2, name: "Joana", slug: "joana" }]);
    expect(restUsers(res(200, body, { "x-wp-total": "12" }))).toEqual({ logins: ["admin", "joana"], total: 12 });
    expect(restUsers(res(401, "{}"))).toBeNull();
    expect(restUsers(res(200, "<!doctype html><html>"))).toBeNull();
  });
  it("/?author=1 com redirect para /author/<slug>/", () => {
    expect(authorRedirect(res(301, "", { location: "https://exemplo.com.br/author/admin/" }))).toBe("admin");
    expect(authorRedirect(res(200, ""))).toBeNull();
    expect(authorRedirect(res(302, "", { location: "/author/%E0%A4%A/" }))).toBe("%E0%A4%A");
  });
  it("máscara para domínio não verificado", () => {
    expect(maskLogin("admin")).toBe("ad***");
  });
});

describe("wpChecks", () => {
  const base: WpInfo = {
    root: "https://exemplo.com.br/",
    plugins: [{ slug: "elementor", version: "3.25.0" }],
    themes: [],
    users: { exposed: ["rest", "author"], count: 3, logins: ["ad***", "jo***", "ma***"], masked: true },
    xmlrpc: true,
    readme: true,
    license: false,
    debugLog: true,
    uploadsListing: false,
  };
  const byId = Object.fromEntries(wpChecks(base).map((c) => [c.id, c]));
  it("usuários: contagem e logins mascarados, sem os completos", () => {
    expect(byId["wp-users"].status).toBe("warn");
    expect(byId["wp-users"].detail).toContain("3 usuários (ad***, jo***, ma***)");
    expect(byId["wp-users"].detail).toContain("verifique a propriedade");
  });
  it("debug.log é falha; xmlrpc e arquivos padrão são atenção; uploads ok", () => {
    expect(byId["wp-debug-log"].status).toBe("fail");
    expect(byId["wp-xmlrpc"].status).toBe("warn");
    expect(byId["wp-default-files"].detail).toContain("/readme.html");
    expect(byId["wp-uploads-listing"].status).toBe("pass");
    expect(byId["wp-components"].detail).toContain("elementor 3.25.0");
  });
});

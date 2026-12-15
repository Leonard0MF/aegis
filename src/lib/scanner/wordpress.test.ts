import { describe, expect, it } from "vitest";
import { detectTech } from "./tech";
import { cmsVersionCheck, feedVersion, mergeWpVersion, readmeVersion, wpRoot } from "./wordpress";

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

import { describe, expect, it } from "vitest";
import { matchCve, type NvdConfiguration } from "./cpe";
import { nvdToVulns, type NvdItem } from "./vulns";
// registros reais da API 2.0 do NVD (services.nvd.nist.gov/rest/json/cves/2.0?cveId=…)
import cve2006_4028 from "./__fixtures__/nvd/CVE-2006-4028.json";
import cve2009_2853 from "./__fixtures__/nvd/CVE-2009-2853.json";
import cve2012_3575 from "./__fixtures__/nvd/CVE-2012-3575.json";
import cve2023_38000 from "./__fixtures__/nvd/CVE-2023-38000.json";
import cve2024_31210 from "./__fixtures__/nvd/CVE-2024-31210.json";

const WP = "wordpress:wordpress";
const conf = (f: { cve: { configurations?: unknown } }) => f.cve.configurations as NvdConfiguration[];

describe("matchCve com fixtures reais do NVD", () => {
  it("CVE-2006-4028 (versões exatas 2.0–2.0.3) não casa com 6.9.4", () => {
    expect(matchCve(conf(cve2006_4028), WP, "6.9.4").match).toBe(false);
    expect(matchCve(conf(cve2006_4028), WP, "2.0.3").match).toBe(true);
  });

  it("CVE-2009-2853 (before 2.8.3) não casa com 6.9.4", () => {
    expect(matchCve(conf(cve2009_2853), WP, "6.9.4").match).toBe(false);
    expect(matchCve(conf(cve2009_2853), WP, "2.8.2").match).toBe(true);
  });

  it("CVE-2009-2853: CPE com update (0.71:beta) é o pré-lançamento, não a 0.71", () => {
    expect(matchCve(conf(cve2009_2853), WP, "0.71-beta").match).toBe(true);
  });

  it("CVE-2012-3575 (plugin RBX Gallery em WordPress): a plataforma não torna o core vulnerável", () => {
    expect(matchCve(conf(cve2012_3575), WP, "6.9.4")).toEqual({ match: false, reason: "not-vulnerable" });
    expect(matchCve(conf(cve2012_3575), "rbx_gallery:rbx_gallery", "2.1").match).toBe(true);
  });

  it("CVE-2024-31210 (faixas com versionEndExcluding) casa dentro da faixa e devolve a correção", () => {
    expect(matchCve(conf(cve2024_31210), WP, "6.4.2")).toEqual({ match: true, fixedIn: "6.4.3" });
    expect(matchCve(conf(cve2024_31210), WP, "6.4.3").match).toBe(false);
    expect(matchCve(conf(cve2024_31210), WP, "6.9.4").match).toBe(false);
  });

  it("CVE-2023-38000 (faixas com versionEndIncluding) respeita o limite inclusivo", () => {
    expect(matchCve(conf(cve2023_38000), WP, "6.3.1").match).toBe(true);
    expect(matchCve(conf(cve2023_38000), WP, "6.3.2").match).toBe(false);
    expect(matchCve(conf(cve2023_38000), WP, "6.9.4").match).toBe(false);
    // o segundo nó é do Gutenberg (target_sw wordpress), não do core
    expect(matchCve(conf(cve2023_38000), "wordpress:gutenberg", "16.8.0").match).toBe(true);
  });

  it("nvdToVulns filtra a resposta do virtualMatchString para WordPress 6.9.4", () => {
    const items = [cve2006_4028, cve2009_2853, cve2012_3575, cve2023_38000, cve2024_31210] as unknown as NvdItem[];
    expect(nvdToVulns(items, { name: "WordPress", version: "6.9.4", cpe: WP })).toEqual([]);
    expect(nvdToVulns(items, { name: "WordPress", version: "6.2.1", cpe: WP }).map((v) => v.id)).toEqual([
      "CVE-2023-38000",
      "CVE-2024-31210",
    ]);
  });
});

describe("nvdToVulns: balde de baixa confiança", () => {
  it("CVE com o produto vulnerável mas sem faixa volta marcada como baixa confiança", () => {
    const item = {
      cve: {
        id: "CVE-0000-0001",
        descriptions: [{ lang: "en", value: "x" }],
        configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*" }] }] }],
      },
    } as NvdItem;
    const [v] = nvdToVulns([item], { name: "WordPress", version: "6.9.4", cpe: WP });
    expect(v.confidence).toBe("low");
    expect(v.fixedIn).toBeUndefined();
  });
});

describe("matchCve: regras sintéticas", () => {
  const range = (m: object): NvdConfiguration[] => [
    { nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", ...m }] }] },
  ];
  it("versionStartExcluding é exclusivo", () => {
    expect(matchCve(range({ versionStartExcluding: "1.20.0" }), "f5:nginx", "1.20.0").match).toBe(false);
    expect(matchCve(range({ versionStartExcluding: "1.20.0", versionEndExcluding: "1.22" }), "f5:nginx", "1.20.1").match).toBe(true);
  });
  it("CPE \"*\" sem limites não casa (faixa desconhecida)", () => {
    expect(matchCve(range({}), "f5:nginx", "1.25.0")).toEqual({ match: false, reason: "unbounded" });
  });
  it("6.10 está fora de uma faixa que termina em 6.9.5", () => {
    expect(matchCve(range({ versionEndExcluding: "6.9.5" }), "f5:nginx", "6.10").match).toBe(false);
    expect(matchCve(range({ versionEndExcluding: "6.9.5" }), "f5:nginx", "6.9.4").match).toBe(true);
  });
});

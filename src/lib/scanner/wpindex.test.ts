import { describe, expect, it } from "vitest";
import { FeedShapeError, reduceFeed } from "./wpindex";
import { lookupWp } from "./wpvulns";

// Registros no formato do feed da Wordfence Intelligence (objeto indexado por UUID).
// Sintéticos: o feed real exige chave; a Action valida o formato real a cada execução.
const feed = {
  "aaaaaaaa-0000-0000-0000-000000000001": {
    id: "aaaaaaaa-0000-0000-0000-000000000001",
    title: "WordPress Core 6.0 - 6.4.2 - Stored XSS",
    cve: "CVE-2024-0001",
    cvss: { score: 6.4, rating: "Medium" },
    informational: false,
    published: "2024-01-30 00:00:00",
    software: [
      {
        type: "core",
        slug: "wordpress",
        affected_versions: { "6.0 - 6.4.2": { from_version: "6.0", from_inclusive: true, to_version: "6.4.2", to_inclusive: true } },
        patched_versions: ["6.4.3"],
      },
    ],
  },
  "bbbbbbbb-0000-0000-0000-000000000002": {
    id: "bbbbbbbb-0000-0000-0000-000000000002",
    title: "Contact Form X <= 5.8 - SQL Injection",
    cve: "CVE-2024-0002",
    cvss: { score: 9.8 },
    published: "2024-03-01 00:00:00",
    software: [
      {
        type: "plugin",
        slug: "contact-form-x",
        affected_versions: { "* - 5.8": { from_version: "*", from_inclusive: true, to_version: "5.8", to_inclusive: true } },
        patched_versions: ["5.9"],
      },
    ],
  },
  "cccccccc-0000-0000-0000-000000000003": {
    id: "cccccccc-0000-0000-0000-000000000003",
    title: "Tema Y < 2.0 - CSRF",
    cve: null,
    cvss: null,
    published: "2024-02-01 00:00:00",
    updated: "2024-05-01 00:00:00",
    software: [
      {
        type: "theme",
        slug: "tema-y",
        affected_versions: { "* - 2.0": { from_version: "*", from_inclusive: true, to_version: "2.0", to_inclusive: false } },
        patched_versions: [],
      },
    ],
  },
  "dddddddd-0000-0000-0000-000000000004": {
    id: "dddddddd-0000-0000-0000-000000000004",
    title: "Informativo",
    informational: true,
    software: [{ type: "plugin", slug: "z", affected_versions: { all: { from_version: "*", to_version: "*" } } }],
  },
};

describe("reduceFeed", () => {
  const index = reduceFeed(feed);

  it("separa core, plugins e temas e ignora registros informativos", () => {
    expect(index.records).toBe(4);
    expect(index.core).toHaveLength(1);
    expect(Object.keys(index.plugins)).toEqual(["contact-form-x"]);
    expect(Object.keys(index.themes)).toEqual(["tema-y"]);
    expect(index.updated).toBe("2024-05-01 00:00:00");
  });

  it("guarda só os campos usados", () => {
    expect(index.plugins["contact-form-x"][0]).toEqual({
      id: "bbbbbbbb-0000-0000-0000-000000000002",
      cve: "CVE-2024-0002",
      t: "Contact Form X <= 5.8 - SQL Injection",
      s: 9.8,
      r: [["*", 1, "5.8", 1]],
      p: "5.9",
    });
  });

  it("recusa feed fora do formato esperado (a Action não commita)", () => {
    expect(() => reduceFeed({ a: 1, b: 2 })).toThrow(FeedShapeError);
    expect(() => reduceFeed("x")).toThrow(FeedShapeError);
  });
});

describe("lookupWp", () => {
  const index = reduceFeed(feed);
  it("core: casa dentro da faixa e não casa na versão corrigida", () => {
    expect(lookupWp(index, "core", "wordpress", "6.4.2", "WordPress").map((v) => v.id)).toEqual(["CVE-2024-0001"]);
    expect(lookupWp(index, "core", "wordpress", "6.9.4", "WordPress")).toEqual([]);
  });
  it("plugin: limite inclusivo e versão corrigida", () => {
    const [v] = lookupWp(index, "plugin", "contact-form-x", "5.8", "Contact Form X");
    expect(v).toMatchObject({ id: "CVE-2024-0002", severity: "critical", fixedIn: "5.9" });
    expect(lookupWp(index, "plugin", "contact-form-x", "5.9", "Contact Form X")).toEqual([]);
  });
  it("tema: limite exclusivo e id da Wordfence quando não há CVE", () => {
    expect(lookupWp(index, "theme", "tema-y", "1.9", "Tema Y").map((v) => v.id)).toEqual(["WF-cccccccc"]);
    expect(lookupWp(index, "theme", "tema-y", "2.0", "Tema Y")).toEqual([]);
  });
});

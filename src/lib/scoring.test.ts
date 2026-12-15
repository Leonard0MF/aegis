import { describe, expect, it } from "vitest";
import type { SecurityCheck, Technology, Vulnerability, VulnTotals } from "@/types/scan";
import { computeScore } from "./scoring";
import { vulnChecks } from "./scanner/vulns";

const c = (status: SecurityCheck["status"], weight: number, extra: Partial<SecurityCheck> = {}): SecurityCheck => ({
  id: `c${Math.random()}`, category: "headers", label: "X", detail: "", status, weight, ...extra,
});

describe("computeScore", () => {
  it("média ponderada: pass inteiro, warn metade, info fora", () => {
    expect(computeScore([c("pass", 10), c("warn", 10), c("fail", 10), c("info", 50)]).score).toBe(50);
  });
  it("cap só vale para falha confirmada", () => {
    const base = [c("pass", 90)];
    expect(computeScore([...base, c("fail", 10, { cap: 30, confidence: "confirmed", label: "Arquivo .env" })])).toMatchObject({
      score: 30, grade: "F", capReason: "Arquivo .env",
    });
    expect(computeScore([...base, c("fail", 10, { cap: 30, confidence: "inferred" })]).score).toBe(90);
    expect(computeScore([...base, c("fail", 10, { cap: 30 })]).score).toBe(90);
  });
});

describe("KEV limita a nota só com versão corroborada", () => {
  const kevVuln: Vulnerability = { id: "CVE-2099-1", aliases: [], summary: "", severity: "critical", cvss: 9.8, affects: "WordPress 6.0.0", kev: true, url: "" };
  const totals: VulnTotals = { total: 1, kev: 1, critical: 1, high: 0, medium: 0, low: 0 };
  const wp = (versionSources: string[], evidence = "meta generator: WordPress 6.0.0"): Technology & { cpe: string } => ({
    name: "WordPress", version: "6.0.0", category: "cms", evidence, versionSources, cpe: "wordpress:wordpress",
  });
  const kevCheck = (t: Technology & { cpe: string }) => vulnChecks([kevVuln], totals, [t]).find((x) => x.id === "vulns-kev")!;

  it("duas fontes concordando: confirmado, com cap", () => {
    expect(kevCheck(wp(["meta generator", "?ver= em /wp-includes/"]))).toMatchObject({ cap: 40, confidence: "confirmed" });
  });
  it("uma fonte só: inferido, sem cap", () => {
    const k = kevCheck(wp(["meta generator"]));
    expect(k.confidence).toBe("inferred");
    expect(k.cap).toBeUndefined();
  });
  it("banner do servidor: inferido mesmo com várias fontes", () => {
    const nginx = { name: "nginx", version: "6.0.0", category: "server" as const, evidence: "header server: nginx/6.0.0", versionSources: ["a", "b"], cpe: "f5:nginx" };
    const k = vulnChecks([{ ...kevVuln, affects: "nginx 6.0.0" }], totals, [nginx]).find((x) => x.id === "vulns-kev")!;
    expect(k.confidence).toBe("inferred");
  });
  it("CVE crítica comum não limita a nota", () => {
    const v = vulnChecks([{ ...kevVuln, kev: false }], { ...totals, kev: 0 }, [wp(["a", "b"])]).find((x) => x.id === "vulns")!;
    expect(v.cap).toBeUndefined();
    expect(v.confidence).toBe("inferred");
  });
});

describe("vulnChecks não diz que consultou o que não consultou", () => {
  it("sem índice da Wordfence, plugins não aparecem como 'nenhuma CVE'", () => {
    const totals: VulnTotals = { total: 0, kev: 0, critical: 0, high: 0, medium: 0, low: 0 };
    const techs = [
      { name: "WordPress", version: "6.9.4", category: "cms" as const, evidence: "meta", cpe: "wordpress:wordpress", wp: { kind: "core" as const, slug: "wordpress" } },
      { name: "whatsapp-mpi (plugin)", version: "1.1.4", category: "plugin" as const, evidence: "x", wp: { kind: "plugin" as const, slug: "whatsapp-mpi" } },
    ];
    const [c] = vulnChecks([], totals, techs, [], { wordpress: "nvd" });
    expect(c.detail).toMatch(/^Nenhuma CVE para WordPress 6\.9\.4 · cobertura de plugins/);
    const [w] = vulnChecks([], totals, techs, [], { wordpress: "wordfence", updated: null });
    expect(w.detail).toMatch(/^Nenhuma CVE para WordPress 6\.9\.4, whatsapp-mpi \(plugin\) 1\.1\.4/);
  });
});

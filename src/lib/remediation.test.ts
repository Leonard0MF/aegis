import { describe, expect, it } from "vitest";
import type { EmailInfo, Technology } from "@/types/scan";
import { remediationFor } from "./remediation";
import { contextualize, UNSAFE_INLINE } from "./scanner/checks";

const wp: Technology[] = [{ name: "WordPress", version: "6.9.4", category: "cms", evidence: "meta generator" }];
const dmarc = (policy: string, reporting: boolean) =>
  ({ dmarc: { record: `v=DMARC1; p=${policy}`, policy, subdomainPolicy: null, pct: 100, reporting } }) as unknown as EmailInfo;

describe("recomendações dependentes de contexto", () => {
  it("CSP unsafe-inline em WordPress: endurecer o resto, não exigir nonce", () => {
    const fix = remediationFor({ id: "csp", detail: `Presente, mas ${UNSAFE_INLINE}` }, { tech: wp })!;
    expect(fix).toContain("endureça o resto da política");
    expect(fix).not.toMatch(/^Defina uma Content-Security-Policy com nonce/);
    expect(remediationFor({ id: "csp", detail: "Header ausente" }, { tech: [] })).toMatch(/nonce ou hash/);
  });
  it("CSP unsafe-inline em WordPress vira severidade baixa (peso 3)", () => {
    const [c] = contextualize(
      [{ id: "csp", category: "headers", label: "CSP", weight: 10, status: "warn", detail: `Presente, mas ${UNSAFE_INLINE}` }],
      wp,
    );
    expect(c.weight).toBe(3);
  });
  it("DMARC p=none: confirmar SPF e DKIM alinhados antes de subir", () => {
    const fix = remediationFor({ id: "dmarc", detail: "" }, { email: dmarc("none", false) })!;
    expect(fix).toMatch(/^Adicione rua=/);
    expect(fix).toContain("SPF e DKIM passam alinhados");
    expect(fix).toContain("quarantine com pct=25");
  });
  it("security.txt e MTA-STS são opcionais", () => {
    expect(remediationFor({ id: "security-txt", detail: "" })).toMatch(/^Opcional para sites pequenos/);
    expect(remediationFor({ id: "mta-sts", detail: "" })).toMatch(/^Opcional para sites pequenos/);
  });
});

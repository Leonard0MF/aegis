import { describe, expect, it } from "vitest";
import type { SecurityCheck } from "@/types/scan";
import { findings } from "./findings";

const c = (id: string, status: SecurityCheck["status"], extra: Partial<SecurityCheck> = {}): SecurityCheck => ({
  id, category: "headers", label: id, status, weight: 5, detail: `evidência de ${id}`, ...extra,
});

const ctx = { domain: "exemplo.com.br", tech: [{ name: "WordPress", version: "6.9.4", category: "cms" as const, evidence: "" }] };

describe("achados em três partes", () => {
  const list = findings(
    [
      c("referrer", "warn"),
      c("dmarc", "warn", { detail: "Política none só monitora" }),
      c("exposed-files", "fail", { cap: 20, confidence: "confirmed", detail: "/.env (Arquivo .env exposto)" }),
      c("wp-users", "warn", { detail: "3 usuários (ad***)" }),
      c("security-txt", "warn", { optional: true }),
      c("hsts", "pass"),
    ],
    ctx,
  );

  it("ordena por impacto real e deixa de fora opcionais e itens ok", () => {
    expect(list.map((f) => f.check.id)).toEqual(["exposed-files", "dmarc", "wp-users", "referrer"]);
  });

  it("o que encontramos traz a evidência coletada", () => {
    expect(list[0].found).toBe("/.env (Arquivo .env exposto)");
  });

  it("cenário concreto: DMARC p=none → e-mail falso de cobrança com o domínio", () => {
    const dmarc = list.find((f) => f.check.id === "dmarc")!;
    expect(dmarc.attack).toContain("financeiro@exemplo.com.br");
    expect(dmarc.attack).toMatch(/boleto|PIX/);
    expect(dmarc.fix.join(" ")).toContain("alinhados");
  });

  it("usuários enumerados → lista de logins pronta para ataque de senha", () => {
    expect(list.find((f) => f.check.id === "wp-users")!.attack).toMatch(/metade das credenciais/);
  });

  it("nenhum texto traz payload, comando ou código de ataque", () => {
    const text = list.flatMap((f) => [f.attack, ...f.fix]).join("\n");
    expect(text).not.toMatch(/<script|curl |wget |sqlmap|hydra|wpscan|' OR |UNION SELECT|\$\(|system\(|alert\(/i);
  });
});

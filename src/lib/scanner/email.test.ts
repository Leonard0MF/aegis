import { describe, expect, it } from "vitest";
import type { EmailInfo } from "@/types/scan";
import { buildChecks } from "./checks";
import { dkimCheck, mailProviders } from "./email";

const email = (over: Partial<EmailInfo>): EmailInfo => ({
  spf: { record: null, all: null, lookups: 0, includes: [] },
  dmarc: { record: null, policy: null, subdomainPolicy: null, pct: 100, reporting: false },
  dkim: [], mtaSts: { record: false, mode: null }, tlsRpt: false, dnssec: null, dkimTried: 18, ...over,
});

describe("provedores de e-mail pelo MX e SPF", () => {
  it("reconhece Google Workspace pelo MX e SendGrid pelo SPF", () => {
    const p = mailProviders(["aspmx.l.google.com", "alt1.aspmx.l.google.com"], "v=spf1 include:sendgrid.net -all")!;
    expect(p.map((x) => x.name)).toEqual(["Google Workspace", "SendGrid"]);
  });
});

describe("DKIM: não encontrado × seletor não testado", () => {
  it("provedor de seletor fixo sem chave: não encontrado", () => {
    const c = dkimCheck(email({ mailProviders: [{ name: "Microsoft 365", selectors: ["selector1", "selector2"], fixed: true }] }));
    expect(c.detail).toMatch(/^Não encontrado: o e-mail é do Microsoft 365 e o seletor padrão \(selector1, selector2\)/);
    expect(c.detail).toContain("18 seletores testados");
  });
  it("provedor desconhecido: inconclusivo", () => {
    expect(dkimCheck(email({ mailProviders: [] })).detail).toMatch(/^Inconclusivo/);
  });
  it("chave encontrada cita o provedor", () => {
    const c = dkimCheck(email({ dkim: ["google"], mailProviders: [{ name: "Google Workspace", selectors: ["google"], fixed: true }] }));
    expect(c.detail).toBe("Chave publicada no seletor google (Google Workspace)");
  });
});

describe("cookies com evidência", () => {
  it("lista cada cookie com as flags", () => {
    const h = new Headers();
    h.append("set-cookie", "PHPSESSID=abc; path=/; Secure; HttpOnly; SameSite=Lax");
    h.append("set-cookie", "wp_lang=pt_BR; path=/");
    const checks = buildChecks({ tls: null, headers: h, overHttps: true, httpRedirectsToHttps: true, dns: { spf: null, dmarc: null, mx: [], caa: [] } });
    const c = checks.find((x) => x.id === "cookies")!;
    expect(c.detail).toBe(
      "2 cookies definidos na página inicial: PHPSESSID (Secure, HttpOnly, SameSite=Lax) · wp_lang (sem Secure, sem HttpOnly, sem SameSite)",
    );
  });
});

import { describe, expect, it } from "vitest";
import type { EmailInfo } from "@/types/scan";
import { buildChecks } from "./checks";
import { dkimCheck, hasDkimKey, isRevokedDkim, mailProviders } from "./email";
import { findings } from "@/lib/findings";
import { computeScore } from "@/lib/scoring";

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
    expect(dkimCheck(email({ mailProviders: [] })).detail).toMatch(/^Não encontrado \(seletores comuns testados\)/);
  });
  it("chave encontrada cita o provedor", () => {
    const c = dkimCheck(email({ dkim: ["google"], mailProviders: [{ name: "Google Workspace", selectors: ["google"], fixed: true }] }));
    expect(c.detail).toBe("Chave ativa publicada (Google Workspace). Seletores: google: ativa");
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

describe("DKIM da Hostinger e chaves revogadas", () => {
  it("reconhece a Hostinger pelo MX e testa os seletores dela", () => {
    const [p] = mailProviders(["mx1.hostinger.com", "mx2.hostinger.com"], "v=spf1 include:_spf.mail.hostinger.com ~all")!;
    expect(p.name).toBe("Hostinger");
    expect(p.selectors).toEqual(expect.arrayContaining(["hostingermail-a", "hostingermail1", "hostingermail2", "hostingermail3", "default", "hostinger"]));
  });
  it("p= vazio é chave revogada, não conta", () => {
    expect(hasDkimKey("v=DKIM1;p=")).toBe(false);
    expect(hasDkimKey("v=DKIM1;k=rsa;p=MIIBIjANBgkq")).toBe(true);
  });
  it("encontrado: observado; não encontrado: inconclusivo, sem afirmar ausência", () => {
    const hostinger = [{ name: "Hostinger", selectors: ["hostingermail-a"], fixed: false }];
    expect(dkimCheck(email({ dkim: ["hostingermail-a"], mailProviders: hostinger }))).toMatchObject({
      status: "pass", weight: 0, confidence: "observed", detail: "Chave ativa publicada (Hostinger). Seletores: hostingermail-a: ativa",
    });
    const miss = dkimCheck(email({ mailProviders: hostinger }));
    expect(miss.confidence).toBe("inconclusive");
    expect(miss.detail).toMatch(/^Não encontrado \(seletores comuns testados, incluindo os do Hostinger\)/);
    expect(miss.detail).toContain("não prova que o DKIM está ausente");
  });
});

describe("DKIM revogado (p= vazio)", () => {
  const hostinger = [{ name: "Hostinger", selectors: ["hostingermail-a", "hostingermail-b"], fixed: false }];
  it("reconhece o registro de revogação", () => {
    expect(isRevokedDkim("v=DKIM1;p=")).toBe(true);
    expect(isRevokedDkim("v=DKIM1; k=rsa; p=; t=s")).toBe(true);
    expect(isRevokedDkim("v=DKIM1;k=rsa;p=MIIBIjANBgkq")).toBe(false);
  });
  it("chave ativa + seletor revogado: OK, peso 0, revogação listada de forma neutra", () => {
    const c = dkimCheck(email({ dkim: ["hostingermail-a"], dkimRevoked: ["hostingermail-b"], mailProviders: hostinger }));
    expect(c).toMatchObject({ status: "pass", weight: 0, confidence: "observed" });
    expect(c.detail).toContain("hostingermail-a: ativa · hostingermail-b: revogada (p= vazio, revogação normal)");
    expect(c.detail).toContain("Seletor revogado não é falha");
  });
  it("não vira achado nem muda a nota", () => {
    const c = dkimCheck(email({ dkim: ["hostingermail-a"], dkimRevoked: ["hostingermail-b"], mailProviders: hostinger }));
    expect(findings([c], { domain: "x.com.br" })).toHaveLength(0);
    expect(computeScore([c]).score).toBe(computeScore([]).score);
  });
  it("só revogado: continua inconclusivo (info), sem atenção", () => {
    const c = dkimCheck(email({ dkimRevoked: ["hostingermail-b"], mailProviders: hostinger }));
    expect(c).toMatchObject({ status: "info", confidence: "inconclusive" });
    expect(c.detail).toContain("hostingermail-b: revogada (p= vazio, revogação normal)");
  });
});

describe("confiança explícita", () => {
  it("checks lidos de DNS/headers saem como observados", () => {
    const checks = buildChecks({ tls: null, headers: new Headers(), overHttps: true, httpRedirectsToHttps: true, dns: { spf: null, dmarc: null, mx: [], caa: [] } });
    expect(checks.every((c) => c.confidence === "observed")).toBe(true);
  });
});

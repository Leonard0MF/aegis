import type { Technology, Vulnerability } from "@/types/scan";

/**
 * Software cuja versão veio do banner do servidor (header Server / X-Powered-By…): nginx, Apache, OpenSSL, PHP.
 * Só nesses casos faz sentido o aviso de backport: distribuições Linux corrigem falhas sem mudar o número
 * da versão do pacote. Um CMS como o WordPress é atualizado pelo próprio site, não pela distribuição.
 */
export const fromBanner = (t: Pick<Technology, "evidence" | "category">) =>
  t.evidence.startsWith("header ") && (t.category === "server" || t.category === "library" || t.category === "language");

/** Alguma CVE afeta software identificado pelo banner? */
export function bannerVulns(tech: Technology[], vulns: Vulnerability[]): boolean {
  const names = new Set(tech.filter((t) => t.version && fromBanner(t)).map((t) => `${t.name} ${t.version}`));
  return vulns.some((v) => names.has(v.affects));
}

/**
 * Versão corroborada: mais de uma fonte independente concorda (ex.: meta generator + ?ver= + feed)
 * e ela não veio do banner do servidor. É a condição para uma CVE do KEV limitar a nota (scoring.ts).
 */
export const corroborated = (t: Pick<Technology, "evidence" | "category" | "versionSources">) =>
  !fromBanner(t) && (t.versionSources?.length ?? 0) >= 2;

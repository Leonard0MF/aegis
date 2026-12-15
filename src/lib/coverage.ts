import type { VulnCoverage } from "@/types/scan";

/** Aviso de cobertura das vulnerabilidades de WordPress (check, painel e relatório). */
export function coverageNote(c: VulnCoverage): string {
  return c.wordpress === "wordfence"
    ? `WordPress consultado na Wordfence Intelligence${c.updated ? ` (dados de ${c.updated.slice(0, 10)})` : ""}`
    : "cobertura de plugins e temas do WordPress limitada: índice da Wordfence não configurado, só o core foi consultado (NVD)";
}

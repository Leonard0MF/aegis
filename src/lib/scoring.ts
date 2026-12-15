import type { Grade, ScanResult, SecurityCheck } from "@/types/scan";

export function gradeFor(score: number): Grade {
  return score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
}

/**
 * Fórmula da nota (0–100):
 *
 *   1. Média ponderada:  bruta = round(100 × Σ ganho / Σ peso)
 *        - cada check tem um peso (`weight`); checks "info" ou de peso 0 ficam fora;
 *        - pass ganha o peso inteiro, warn ganha metade, fail não ganha nada.
 *
 *   2. Limite por achado grave:  nota = min(bruta, menor `cap` entre os checks que valem como limite)
 *      Um check só limita a nota se TODAS as condições valem:
 *        - status "fail";
 *        - tem `cap`;
 *        - `confidence === "confirmed"`: há evidência direta coletada no scan.
 *      Confirmados: arquivo exposto com conteúdo validado (.env, .git, dump, debug.log…), listagem em
 *      blocklist, porta crítica aberta, subdomain takeover (CNAME órfão + assinatura do serviço).
 *      Inferidos (só pesam na média, nunca limitam): CVE deduzida da versão anunciada.
 *      Exceção: CVE do catálogo CISA KEV limita a nota SE a versão afetada foi corroborada por mais de
 *      uma fonte independente (ex.: meta generator + ?ver= dos assets + feed) e não veio do banner do
 *      servidor. KEV deduzida só do banner (nginx/1.18.0) continua inferida (backport da distribuição).
 *      Ver `vulnChecks` em scanner/vulns.ts.
 *
 *   3. Conceito: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, F < 50.
 *
 * Assim um `.env` exposto não vira "B" só porque os headers estão bonitos, mas uma suposição sobre a
 * versão também não derruba a nota de quem não tem o problema.
 */
export function computeScore(checks: SecurityCheck[]): {
  score: number;
  grade: Grade;
  capReason?: string;
} {
  let total = 0;
  let earned = 0;
  let cap = 100;
  let capReason: string | undefined;

  for (const c of checks) {
    if (c.cap !== undefined && c.status === "fail" && c.confidence === "confirmed" && c.cap < cap) {
      cap = c.cap;
      capReason = c.label;
    }
    if (c.status === "info" || c.weight === 0) continue;
    total += c.weight;
    if (c.status === "pass") earned += c.weight;
    else if (c.status === "warn") earned += c.weight / 2;
  }

  const raw = total === 0 ? 0 : Math.round((earned / total) * 100);
  const score = Math.min(raw, cap);
  return { score, grade: gradeFor(score), capReason: score < raw ? capReason : undefined };
}

/**
 * Junta checks de uma etapa posterior (superfície, testes ativos) ao resultado:
 * troca os checks das categorias dessa etapa e recalcula a nota.
 */
export function mergeChecks(
  result: ScanResult,
  categories: SecurityCheck["category"][],
  checks: SecurityCheck[],
  patch: Partial<ScanResult>,
): ScanResult {
  const kept = result.checks.filter((c) => !categories.includes(c.category));
  const merged = [...kept, ...checks];
  const { score, grade, capReason } = computeScore(merged);
  return { ...result, ...patch, checks: merged, score, grade, capReason };
}

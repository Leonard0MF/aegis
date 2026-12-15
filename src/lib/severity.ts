/**
 * Escala única de severidade do app e do relatório: Crítico, Alto, Médio, Baixo, OK.
 * O nível de um achado vem do impacto calculado em findings.ts; o app (console) e o relatório
 * (editorial) usam esta mesma função e a mesma ordem.
 */
export type Level = "critical" | "high" | "medium" | "low" | "ok";

export const LEVELS: Level[] = ["critical", "high", "medium", "low", "ok"];

export const LEVEL_LABEL: Record<Level, string> = {
  critical: "Crítico",
  high: "Alto",
  medium: "Médio",
  low: "Baixo",
  ok: "OK",
};

/** impacto 1–12 de findings.ts → nível */
export const levelOf = (impact: number): Level => (impact >= 9 ? "critical" : impact >= 7 ? "high" : impact >= 4 ? "medium" : "low");

/** Classes do app (fundo escuro) */
export const LEVEL_TEXT: Record<Level, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  ok: "text-sev-ok",
};

/** Classes do relatório (papel claro) */
export const LEVEL_PAPER: Record<Level, string> = {
  critical: "text-paper-critical",
  high: "text-paper-high",
  medium: "text-paper-medium",
  low: "text-paper-low",
  ok: "text-paper-ok",
};

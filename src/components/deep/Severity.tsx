import type { Severity } from "@/types/scan";

/** Severidade de CVE na mesma escala de cor do app; plano, sem fundo. */
export const SEVERITY_META: Record<Severity | "info", { label: string; chip: string; text: string }> = {
  critical: { label: "Crítica", chip: "text-sev-critical", text: "text-sev-critical" },
  high: { label: "Alta", chip: "text-sev-high", text: "text-sev-high" },
  medium: { label: "Média", chip: "text-sev-medium", text: "text-sev-medium" },
  low: { label: "Baixa", chip: "text-sev-low", text: "text-sev-low" },
  info: { label: "Info", chip: "text-dim", text: "text-dim" },
};

export function SeverityBadge({ severity, score }: { severity: Severity | "info"; score?: number }) {
  const m = SEVERITY_META[severity];
  return (
    <span className={`inline-flex items-center gap-1 text-[11px] font-medium whitespace-nowrap ${m.chip}`}>
      {m.label}
      {score !== undefined && <span className="font-mono">{score.toFixed(1)}</span>}
    </span>
  );
}

export function KevBadge() {
  return (
    <span
      title="Catálogo CISA KEV: exploração ativa confirmada"
      className="inline-flex items-center rounded-sm bg-sev-critical px-1.5 py-px text-[10px] font-semibold uppercase tracking-wide text-canvas whitespace-nowrap"
    >
      Explorada
    </span>
  );
}

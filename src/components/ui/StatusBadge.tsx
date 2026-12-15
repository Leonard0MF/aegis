import type { CheckStatus } from "@/types/scan";

/** Estado de um check. Sem fundo nem anel: ponto + rótulo na cor da escala de severidade. */
export const STATUS_META: Record<CheckStatus, { label: string; text: string; dot: string; chip: string }> = {
  pass: { label: "OK", text: "text-sev-ok", dot: "bg-sev-ok", chip: "text-sev-ok" },
  warn: { label: "Atenção", text: "text-sev-medium", dot: "bg-sev-medium", chip: "text-sev-medium" },
  fail: { label: "Falha", text: "text-sev-critical", dot: "bg-sev-critical", chip: "text-sev-critical" },
  info: { label: "Info", text: "text-dim", dot: "bg-dim", chip: "text-dim" },
};

export default function StatusBadge({ status }: { status: CheckStatus }) {
  const m = STATUS_META[status];
  return (
    <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium whitespace-nowrap ${m.chip}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${m.dot}`} />
      {m.label}
    </span>
  );
}

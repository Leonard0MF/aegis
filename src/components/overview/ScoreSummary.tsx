import type { ScanResult } from "@/types/scan";
import { levelCounts } from "@/lib/findings";
import { LEVELS, LEVEL_LABEL, LEVEL_TEXT } from "@/lib/severity";
import { plural } from "@/lib/plural";

interface Props {
  data?: ScanResult;
  isLoading: boolean;
}

/**
 * Topo da Visão geral: nota em cor neutra (a cor fica só para severidade), faixa com a contagem por
 * nível (mesma escala do relatório) e os fatos rápidos do alvo.
 */
export default function ScoreSummary({ data, isLoading }: Props) {
  const counts = data ? levelCounts(data.checks, data) : null;
  const tls = data?.tls;

  return (
    <section aria-label="Resumo" className="rounded-lg border border-line bg-panel grid grid-cols-1 md:grid-cols-[auto_1fr]">
      <div className="px-5 py-4 md:border-r border-b md:border-b-0 border-line min-w-44">
        <p className="text-[11px] uppercase tracking-wider text-dim">Nota</p>
        <p className="mt-1 font-mono tabular-nums text-fg">
          <span className="text-4xl font-medium">{isLoading ? "…" : data ? data.score : "–"}</span>
          {data && !isLoading && <span className="ml-2 text-2xl text-muted">{data.grade}</span>}
        </p>
        <p className="text-xs text-dim mt-1">média ponderada · 0–100</p>
        {data?.capReason && !isLoading && (
          <p className="mt-2 max-w-56 text-xs leading-snug text-sev-critical">
            Limitada pelo achado grave “{data.capReason}”.
          </p>
        )}
      </div>

      <div className="flex flex-col">
        <ul className="grid grid-cols-5 border-b border-line">
          {LEVELS.map((l) => (
            <li key={l} className="px-4 py-3 border-r border-line last:border-r-0">
              <p className="text-[11px] text-dim">{LEVEL_LABEL[l]}</p>
              <p className={`font-mono text-2xl tabular-nums ${counts && counts[l] > 0 ? LEVEL_TEXT[l] : "text-dim"}`}>
                {isLoading || !counts ? "–" : counts[l]}
              </p>
            </li>
          ))}
        </ul>
        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-x-6 gap-y-2 px-4 py-3 text-xs">
          <Fact k="IP" v={data?.ip} />
          <Fact k="Certificado" v={!data ? undefined : tls ? `${tls.valid ? "válido" : "inválido"} · ${plural(tls.daysRemaining, "dia")}` : "sem HTTPS"} />
          <Fact k="Redirecionamentos" v={data ? String(data.redirects.length) : undefined} />
          <Fact k="Duração" v={data ? `${data.durationMs} ms` : undefined} />
        </dl>
      </div>
    </section>
  );
}

function Fact({ k, v }: { k: string; v?: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-dim">{k}</dt>
      <dd className="font-mono text-fg truncate" title={v}>{v ?? "–"}</dd>
    </div>
  );
}

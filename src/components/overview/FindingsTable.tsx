"use client";

import { Fragment, useState } from "react";
import { ChevronRight } from "lucide-react";
import type { ScanResult } from "@/types/scan";
import Panel from "@/components/ui/Panel";
import { CATEGORY_LABEL } from "@/components/SecurityStatus";
import { findings } from "@/lib/findings";
import { confidenceLabel } from "@/lib/confidence";
import { LEVEL_LABEL, LEVEL_TEXT, levelOf } from "@/lib/severity";
import { plural } from "@/lib/plural";

/** Achados abertos ordenados por impacto; cada linha abre o cenário de ataque e a correção. */
export default function FindingsTable({ data, isLoading }: { data?: ScanResult; isLoading: boolean }) {
  const list = data ? findings(data.checks, data) : [];
  const [open, setOpen] = useState<string | null>(null);

  return (
    <Panel
      title="Achados"
      subtitle={data && !isLoading ? `${plural(list.length, "achado aberto", "achados abertos")} · ordem por impacto` : undefined}
      bodyClassName="!p-0"
    >
      {isLoading ? (
        <div className="space-y-2 p-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-8 rounded bg-panel-2 animate-pulse" />
          ))}
        </div>
      ) : !data ? (
        <p className="p-4 text-sm text-dim">Faça um scan para ver os achados.</p>
      ) : list.length === 0 ? (
        <p className="p-4 text-sm text-sev-ok">Nenhum achado aberto.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-[13px]">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-dim">
                <th scope="col" className="px-4 py-2 font-medium w-24">Nível</th>
                <th scope="col" className="px-2 py-2 font-medium">Achado</th>
                <th scope="col" className="px-2 py-2 font-medium hidden md:table-cell">Categoria</th>
                <th scope="col" className="px-4 py-2 font-medium hidden sm:table-cell">Confiança</th>
              </tr>
            </thead>
            <tbody>
              {list.map((f) => {
                const l = levelOf(f.impact);
                const id = f.check.id;
                const expanded = open === id;
                return (
                  <Fragment key={id}>
                    <tr className={`border-b border-line align-top ${expanded ? "bg-panel-2" : "hover:bg-panel-2/60"}`}>
                      <td className={`px-4 py-2 font-medium whitespace-nowrap ${LEVEL_TEXT[l]}`}>{LEVEL_LABEL[l]}</td>
                      <td className="px-2 py-2">
                        <button
                          type="button"
                          aria-expanded={expanded}
                          aria-controls={`f-${id}`}
                          onClick={() => setOpen(expanded ? null : id)}
                          className="flex w-full items-start gap-1.5 text-left text-fg"
                        >
                          <ChevronRight
                            size={14}
                            aria-hidden="true"
                            className={`mt-0.5 shrink-0 text-dim transition-transform ${expanded ? "rotate-90" : ""}`}
                          />
                          <span className="min-w-0">
                            <span className="block">{f.check.label}</span>
                            <span className="text-xs text-dim line-clamp-1">{f.found}</span>
                          </span>
                        </button>
                      </td>
                      <td className="px-2 py-2 text-muted hidden md:table-cell whitespace-nowrap">{CATEGORY_LABEL[f.check.category]}</td>
                      <td className="px-4 py-2 text-muted hidden sm:table-cell font-mono text-xs">{confidenceLabel(f.check.confidence)}</td>
                    </tr>
                    {expanded && (
                      <tr id={`f-${id}`} className="border-b border-line bg-panel-2">
                        <td />
                        <td colSpan={3} className="px-2 pb-4 pt-1">
                          <dl className="grid gap-3 md:grid-cols-3 text-xs leading-relaxed">
                            <div>
                              <dt className="text-dim mb-1">O que encontramos</dt>
                              <dd className="text-fg font-mono break-words">{f.found}</dd>
                            </div>
                            <div>
                              <dt className="text-dim mb-1">Como um atacante poderia usar isso</dt>
                              <dd className="text-muted">{f.attack}</dd>
                            </div>
                            <div>
                              <dt className="text-dim mb-1">Como corrigir</dt>
                              <dd className="text-muted">
                                <ol className="list-decimal pl-4 space-y-1">
                                  {f.fix.map((s, i) => <li key={i}>{s}</li>)}
                                </ol>
                              </dd>
                            </div>
                          </dl>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

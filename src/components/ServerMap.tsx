"use client";

import type { GeoInfo, GeoLocation, ScanResult } from "@/types/scan";
import type { MarkerKind } from "@/components/globe/Globe";
import { ANYCAST } from "@/lib/infra";

const KIND_META: Record<MarkerKind, { label: string; dot: string }> = {
  server: { label: "Servidor web", dot: "bg-fg" },
  mail: { label: "E-mail (MX)", dot: "bg-dim" },
  origin: { label: "Origem do scan (servidor do AEGIS)", dot: "bg-line-strong" },
};

export function Legend() {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-dim">
      {(Object.keys(KIND_META) as MarkerKind[]).map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span className={`h-2 w-2 rounded-full ${KIND_META[k].dot}`} />
          {KIND_META[k].label}
        </span>
      ))}
      <span className="inline-flex items-center gap-1.5" title="Conexões ilustrativas entre grandes cidades; não são dados reais">
        <span className="h-px w-3 bg-bad/70" />
        Tráfego simulado
      </span>
    </div>
  );
}

/** Redes anycast/CDN: o mesmo IP responde de vários datacenters; a cidade é só a sede registrada. */
export const isAnycast = (g: GeoLocation) => ANYCAST.test(g.org);

function Location({ g, kind }: { g: GeoLocation; kind: MarkerKind }) {
  const place = [g.city, g.region !== g.city ? g.region : "", g.country].filter(Boolean).join(", ");
  const anycast = kind !== "origin" && isAnycast(g);
  return (
    <li className="flex items-start gap-3 py-2.5 border-b border-line/60 last:border-0">
      <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${KIND_META[kind].dot}`} />
      <div className="min-w-0 flex-1">
        <p className="text-[13px] text-fg">
          {place || "Local desconhecido"}
          {anycast && (
            <span
              className="ml-2 rounded border border-line px-1.5 py-px text-[10px] text-muted align-middle"
              title="Rede anycast/CDN: este IP é atendido de vários datacenters. A cidade mostrada é a sede registrada do provedor."
            >
              anycast
            </span>
          )}
        </p>
        <p className="text-xs text-dim truncate" title={g.org}>
          {g.host ? `${g.host} · ` : ""}
          {g.org || "Provedor desconhecido"}
          {g.asn ? ` · AS${g.asn}` : ""}
        </p>
      </div>
      <span className="font-mono text-[11px] text-muted text-right [overflow-wrap:anywhere] max-w-[45%]">{g.ip}</span>
    </li>
  );
}

/** chave estável de um scan (para foco/animação do globo) */
export const scanKey = (r: ScanResult) => `${r.domain}@${r.scannedAt}`;

export function ServerList({ geo }: { geo: GeoInfo }) {
  const rows: { g: GeoLocation; kind: MarkerKind }[] = [
    ...geo.servers.map((g) => ({ g, kind: "server" as const })),
    ...geo.mail.map((g) => ({ g, kind: "mail" as const })),
    ...(geo.origin ? [{ g: geo.origin, kind: "origin" as const }] : []),
  ];
  if (rows.length === 0) {
    return <p className="text-sm text-dim py-3">Não foi possível geolocalizar os servidores.</p>;
  }
  return (
    <ul>
      {rows.map(({ g, kind }) => (
        <Location key={`${kind}-${g.ip}`} g={g} kind={kind} />
      ))}
    </ul>
  );
}

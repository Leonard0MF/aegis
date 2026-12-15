import type { GeoInfo, GeoLocation } from "@/types/scan";
import { isAnycast } from "@/lib/infra";
import { LAND_MASK_B64, LAND_MASK_H, LAND_MASK_W } from "./landMask";

/*
 * Mapa estático da infraestrutura: projeção equiretangular, terra em pontos (Natural Earth 110m) e só os
 * IPs reais do scan (servidores web e MX, de geo.ts). Sem animação, sem linhas, sem tráfego: é um SVG puro.
 */

const TOP = 84; // latitude da borda de cima (corta o Ártico vazio)
const BOTTOM = -58; // e de baixo (a máscara não tem Antártida)
const STEP = 2.5; // graus entre os pontos de terra
const W = 360;
const H = TOP - BOTTOM;

const x = (lon: number) => lon + 180;
const y = (lat: number) => TOP - lat;

let landPath: string | null = null;

/** Um único <path> com um segmento de comprimento zero por ponto de terra (traço redondo = ponto). */
function land(): string {
  if (landPath) return landPath;
  const bin = atob(LAND_MASK_B64);
  const isLand = (lat: number, lon: number) => {
    const r = Math.min(LAND_MASK_H - 1, Math.max(0, Math.floor(90 - lat)));
    const c = Math.min(LAND_MASK_W - 1, Math.max(0, Math.floor(lon + 180)));
    const i = r * LAND_MASK_W + c;
    return (bin.charCodeAt(i >> 3) >> (i & 7)) & 1;
  };
  const d: string[] = [];
  for (let lat = TOP - STEP / 2; lat > BOTTOM; lat -= STEP) {
    for (let lon = -180 + STEP / 2; lon < 180; lon += STEP) {
      if (isLand(lat, lon)) d.push(`M${x(lon).toFixed(2)} ${y(lat).toFixed(2)}h0`);
    }
  }
  landPath = d.join("");
  return landPath;
}

type Role = "web" | "mx";
interface Point {
  role: Role;
  g: GeoLocation;
}

const placeOf = (g: GeoLocation) => [g.city, g.countryCode].filter(Boolean).join(" · ") || g.ip;

export function infraPoints(geo: GeoInfo): Point[] {
  return [
    ...geo.servers.map((g) => ({ role: "web" as const, g })),
    ...geo.mail.map((g) => ({ role: "mx" as const, g })),
  ].filter(({ g }) => Number.isFinite(g.lat) && Number.isFinite(g.lon) && !(g.lat === 0 && g.lon === 0));
}

export default function InfraMap({ geo, className = "" }: { geo: GeoInfo; className?: string }) {
  const points = infraPoints(geo);
  // um rótulo por local (web e MX no mesmo datacenter não se sobrepõem)
  const labels = new Map<string, { lat: number; lon: number; text: string }>();
  for (const { g } of points) {
    const k = `${g.lat.toFixed(1)},${g.lon.toFixed(1)}`;
    if (!labels.has(k)) labels.set(k, { lat: g.lat, lon: g.lon, text: placeOf(g) });
  }

  return (
    <figure className={className}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`Mapa com ${points.length} servidores: ${points.map(({ role, g }) => `${role === "web" ? "web" : "e-mail"} em ${placeOf(g)}`).join("; ")}`}
        className="block h-auto w-full"
      >
        <path d={land()} stroke="var(--color-line-strong)" strokeWidth={1.1} strokeLinecap="round" fill="none" />
        {[...labels.values()].map((l) => {
          const right = l.lon > 120; // perto da borda direita, o rótulo vai para a esquerda
          return (
            <text
              key={`${l.lat},${l.lon}`}
              x={x(l.lon) + (right ? -5 : 5)}
              y={y(l.lat) + 1.6}
              textAnchor={right ? "end" : "start"}
              fontSize={5}
              fill="var(--color-muted)"
              className="hidden font-mono sm:block"
            >
              {l.text}
            </text>
          );
        })}
        {points.map(({ role, g }) =>
          role === "web" ? (
            <circle key={`w-${g.ip}`} cx={x(g.lon)} cy={y(g.lat)} r={2.6} fill="var(--color-fg)" stroke="var(--color-canvas)" strokeWidth={0.8}>
              <title>{`Web · ${g.ip} · ${g.org}${isAnycast(g) ? " (anycast: sede do provedor)" : ""}`}</title>
            </circle>
          ) : (
            <circle key={`m-${g.ip}`} cx={x(g.lon)} cy={y(g.lat)} r={3.4} fill="none" stroke="var(--color-muted)" strokeWidth={1}>
              <title>{`E-mail (MX) · ${g.host ?? g.ip} · ${g.org}${isAnycast(g) ? " (anycast: sede do provedor)" : ""}`}</title>
            </circle>
          ),
        )}
      </svg>
      <figcaption className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-dim">
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="h-2 w-2 rounded-full bg-fg" /> Servidor web
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full border border-muted" /> E-mail (MX)
        </span>
        <span>Localização aproximada por IP; em CDN/anycast aparece a sede do provedor.</span>
      </figcaption>
      <ul className="mt-3 divide-y divide-line border-t border-line text-xs">
        {points.map(({ role, g }) => (
          <li key={`${role}-${g.ip}`} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 py-1.5">
            <span className="text-muted">
              {role === "web" ? "Web" : "E-mail (MX)"} · <span className="text-fg">{[g.city, g.countryCode].filter(Boolean).join(", ") || "local desconhecido"}</span>
            </span>
            <span className="font-mono text-dim [overflow-wrap:anywhere]">
              {g.host ? `${g.host} · ` : ""}{g.ip}{g.asn ? ` · AS${g.asn}` : ""}
            </span>
          </li>
        ))}
      </ul>
    </figure>
  );
}

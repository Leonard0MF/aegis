import type { GeoLocation, ScanResult } from "@/types/scan";
import Panel from "@/components/ui/Panel";
import { isAnycast } from "@/components/ServerMap";

/** Onde o site e o e-mail estão hospedados, em tabela (o globo fica no botão "Mapa"). */
export default function InfraTable({ data, isLoading }: { data?: ScanResult; isLoading: boolean }) {
  const geo = data?.geo;
  const rows: { role: string; g: GeoLocation }[] = geo
    ? [...geo.servers.map((g) => ({ role: "Web", g })), ...geo.mail.map((g) => ({ role: "E-mail (MX)", g }))]
    : [];

  return (
    <Panel title="Infraestrutura" subtitle="Localização aproximada por IP" bodyClassName="!p-0">
      {isLoading ? (
        <div className="h-20 m-4 rounded bg-panel-2 animate-pulse" />
      ) : !data ? (
        <p className="p-4 text-sm text-dim">Faça um scan para ver a infraestrutura.</p>
      ) : !geo ? (
        <p className="p-4 text-sm text-dim">Este scan é anterior a esta tabela. Escaneie de novo.</p>
      ) : rows.length === 0 ? (
        <p className="p-4 text-sm text-dim">Não foi possível localizar os servidores.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-line text-left text-[11px] uppercase tracking-wider text-dim">
                <th scope="col" className="px-4 py-2 font-medium">Função</th>
                <th scope="col" className="px-2 py-2 font-medium">Host / IP</th>
                <th scope="col" className="px-2 py-2 font-medium">Provedor</th>
                <th scope="col" className="px-4 py-2 font-medium">País</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ role, g }) => (
                <tr key={`${role}-${g.ip}`} className="border-b border-line last:border-0 align-top">
                  <td className="px-4 py-2 text-muted whitespace-nowrap">{role}</td>
                  <td className="px-2 py-2 font-mono text-fg whitespace-nowrap">
                    {g.host && <span className="block">{g.host}</span>}
                    <span className={g.host ? "text-dim" : ""}>{g.ip}</span>
                  </td>
                  <td className="px-2 py-2 text-fg">
                    {g.org || "desconhecido"}
                    <span className="block font-mono text-dim">
                      {g.asn ? `AS${g.asn}` : ""}
                      {isAnycast(g) ? `${g.asn ? " · " : ""}borda anycast/CDN` : ""}
                    </span>
                  </td>
                  <td className="px-4 py-2 font-mono text-muted" title={g.country}>{g.countryCode || "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

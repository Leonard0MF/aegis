import type { Metadata } from "next";
import ReportView from "@/components/report/ReportView";

type Props = { searchParams: Promise<{ d?: string | string[] }> };

const domainOf = (d?: string | string[]) => ((Array.isArray(d) ? d[0] : d) ?? "").trim().toLowerCase();

/** O título vira o nome sugerido do arquivo em "Salvar como PDF". */
export async function generateMetadata({ searchParams }: Props): Promise<Metadata> {
  const d = domainOf((await searchParams).d).slice(0, 253);
  return { title: d ? `Relatório AEGIS - ${d}` : "Relatório · AEGIS" };
}

export default async function ReportPage({ searchParams }: Props) {
  return <ReportView domain={domainOf((await searchParams).d)} />;
}

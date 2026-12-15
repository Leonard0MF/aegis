"use client";

import type { ActiveInfo, ScanResult, SecurityCheck } from "@/types/scan";
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { FileText, Map as MapIcon, X } from "lucide-react";
import Sidebar from "@/components/Sidebar";
import ScoreSummary from "@/components/overview/ScoreSummary";
import FindingsTable from "@/components/overview/FindingsTable";
import InfraTable from "@/components/overview/InfraTable";
import SecurityStatus from "@/components/SecurityStatus";
import DomainScanner from "@/components/DomainScanner";
import { DnsDetails, TlsDetails } from "@/components/ScanDetails";
import InfraMap from "@/components/map/InfraMap";
import { scanKey } from "@/lib/infra";
import VulnsPanel from "@/components/deep/VulnsPanel";
import SurfacePanel from "@/components/deep/SurfacePanel";
import ReputationPanel from "@/components/deep/ReputationPanel";
import ActivePanel from "@/components/deep/ActivePanel";
import { scanDomain, scanSurface } from "@/lib/services/scanner";
import { mergeChecks } from "@/lib/scoring";
import { getLastScan, getLatestFor, saveScan } from "@/lib/storage/scanHistory";
import { getSettings } from "@/lib/storage/settings";

/** Alvo usado quando o AEGIS roda em localhost/IP e não há domínio próprio para se auto-diagnosticar. */
const FALLBACK_TARGET = process.env.NEXT_PUBLIC_AEGIS_DEFAULT_TARGET || "github.com";

/** Domínio onde o AEGIS está hospedado, ou null se for localhost / IP / host interno. */
function selfDomain(): string | null {
  const host = window.location.hostname;
  if (!host.includes(".") || /^[\d.]+$/.test(host) || host.includes(":") || /\.(local|localhost)$/.test(host)) {
    return null;
  }
  return host;
}

export default function Home() {
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [isSelfScan, setIsSelfScan] = useState(false);
  const booted = useRef(false);
  const mapDialog = useRef<HTMLDialogElement>(null);
  /** scan cuja superfície está sendo mapeada (uma etapa de um scan antigo não mexe no indicador do atual) */
  const [surfaceKey, setSurfaceKey] = useState<string | null>(null);
  const [surfaceError, setSurfaceError] = useState<string | null>(null);
  const [issuesOnly, setIssuesOnly] = useState(false);
  /** scan exibido agora: etapas em segundo plano só aplicam o resultado se ele ainda for o mesmo */
  const current = useRef<ScanResult | null>(null);

  const show = useCallback((r: ScanResult | null) => {
    current.current = r;
    setScanResult(r);
  }, []);

  /** Aplica uma etapa posterior (superfície, testes ativos) ao scan exibido e salva no histórico. */
  const patch = useCallback(
    (forKey: string, update: (r: ScanResult) => ScanResult) => {
      const r = current.current;
      if (!r || scanKey(r) !== forKey) return; // o usuário já está vendo outro scan
      const next = update(r);
      show(next);
      saveScan(next);
    },
    [show],
  );

  const runSurface = useCallback(
    async (r: ScanResult) => {
      const key = scanKey(r);
      setSurfaceKey(key);
      setSurfaceError(null);
      try {
        const { surface, checks } = await scanSurface(r.domain);
        patch(key, (cur) => mergeChecks(cur, ["surface"], checks, { surface }));
      } catch (err) {
        if (current.current && scanKey(current.current) === key) {
          setSurfaceError(err instanceof Error ? err.message : "Falha ao mapear a superfície");
        }
      } finally {
        setSurfaceKey((k) => (k === key ? null : k));
      }
    },
    [patch],
  );

  const applyActive = useCallback(
    (active: ActiveInfo, checks: SecurityCheck[]) => {
      const r = current.current;
      if (r) patch(scanKey(r), (cur) => mergeChecks(cur, ["exposure"], checks, { active }));
    },
    [patch],
  );


  const runScan = useCallback(async (domain: string, self = false) => {
    if (!domain) return;
    setLoading(true);
    setError(null);
    setSurfaceError(null);
    try {
      const result = await scanDomain(domain);
      show(result);
      setIsSelfScan(self);
      saveScan(result);
      // subdomínios demoram mais: chegam depois, sem travar o painel (desligável em Configurações)
      if (getSettings().autoSurface) void runSurface(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Falha no scan");
    } finally {
      setLoading(false);
    }
  }, [show, runSurface]);

  // Ao abrir: mostra o último scan salvo; sem histórico, faz o auto-diagnóstico do próprio domínio.
  useEffect(() => {
    if (booted.current) return;
    booted.current = true;
    const settings = getSettings();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- preferência lida uma vez do storage
    if (settings.issuesOnlyByDefault) setIssuesOnly(true);
    // /?d=dominio (vindo da página Ativos) abre o último scan salvo daquele domínio
    const wanted = new URLSearchParams(window.location.search).get("d");
    const last = (wanted && getLatestFor(wanted.toLowerCase())) || getLastScan();
    if (last) {
      show(last);
      return;
    }
    const self = selfDomain();
    void runScan(self ?? (settings.defaultTarget || FALLBACK_TARGET), self !== null);
  }, [runScan, show]);

  const dataKey = loading ? "loading" : scanResult ? scanKey(scanResult) : "empty";

  return (
    <main className="app-bg min-h-dvh relative lg:h-dvh lg:overflow-hidden">
      <div className="flex flex-col lg:flex-row lg:h-dvh">
        <Sidebar />

        <section className="flex-1 min-h-0 min-w-0 flex flex-col px-4 py-5 md:px-8 md:py-6 lg:overflow-hidden">
          <header className="relative z-30 flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-5 md:mb-6">
            <div className="min-w-0">
              <h1 className="text-xl font-semibold tracking-tight text-fg">Visão geral</h1>
              <p className="text-sm text-muted mt-1 flex flex-wrap items-center gap-x-2 gap-y-1">
                {error ? (
                  <span role="alert" className="text-bad">Erro: {error}</span>
                ) : loading ? (
                  "Escaneando…"
                ) : scanResult ? (
                  <>
                    <span className="font-mono text-fg">{scanResult.domain}</span>
                    {isSelfScan && (
                      <span className="rounded border border-line px-1.5 py-px text-[11px] text-muted">
                        auto-diagnóstico
                      </span>
                    )}
                    <span className="text-dim">{new Date(scanResult.scannedAt).toLocaleString("pt-BR")}</span>
                  </>
                ) : (
                  "Nenhum scan ainda"
                )}
              </p>
            </div>

            <div className="flex items-center gap-2 sm:gap-3 w-full lg:w-auto">
              <div className="flex-1 min-w-0 lg:w-[26rem]">
                <DomainScanner
                  key={scanResult?.domain ?? "empty"}
                  initialValue={scanResult?.domain ?? ""}
                  onScan={(d) => runScan(d)}
                  isLoading={loading}
                />
              </div>
              {scanResult && !loading && (
                <Link
                  href={`/report?d=${encodeURIComponent(scanResult.domain)}`}
                  aria-label={`Relatório de ${scanResult.domain}`}
                  title="Relatório (PDF)"
                  className="shrink-0 inline-flex items-center gap-2 rounded-md border border-line bg-panel px-3 sm:px-3.5 py-2.5 text-sm text-muted hover:text-fg hover:border-line-strong transition-colors whitespace-nowrap"
                >
                  <FileText size={16} />
                  <span className="hidden sm:inline">Relatório</span>
                </Link>
              )}
              {scanResult?.geo && !loading && (
                <button
                  type="button"
                  onClick={() => mapDialog.current?.showModal()}
                  aria-haspopup="dialog"
                  className="shrink-0 inline-flex items-center gap-2 rounded-md border border-line bg-panel px-3 sm:px-3.5 py-2.5 text-sm text-muted hover:text-fg hover:border-line-strong transition-colors whitespace-nowrap"
                >
                  <MapIcon size={16} aria-hidden="true" />
                  <span className="hidden sm:inline">Mapa</span>
                  <span className="sr-only sm:hidden">Mapa da infraestrutura</span>
                </button>
              )}
            </div>
          </header>

          <div className="space-y-4 pb-6 lg:flex-1 lg:min-h-0 lg:overflow-y-auto lg:-mr-2 lg:pr-2">
            <ScoreSummary data={scanResult ?? undefined} isLoading={loading} />

            {/*
              xl: a coluna principal flui com a página; a da direita (infraestrutura + verificações) fica
              fixa no topo da área de rolagem com altura limitada, e a lista de verificações rola por dentro.
              Sem esse limite a lista completa (~40 checks) deixava a coluna da direita ~6x mais alta que a
              esquerda. Abaixo do xl tudo vira uma coluna só, na ordem do HTML.
            */}
            <div className="grid gap-4 xl:grid-cols-3 xl:items-start">
              <div className="xl:col-span-2 space-y-4 min-w-0">
                <FindingsTable data={scanResult ?? undefined} isLoading={loading} />
                <VulnsPanel key={`v-${dataKey}`} data={scanResult ?? undefined} isLoading={loading} />
                <SurfacePanel
                  key={`s-${dataKey}`}
                  data={loading ? undefined : scanResult ?? undefined}
                  running={!!scanResult && surfaceKey === scanKey(scanResult)}
                  error={surfaceError}
                  onRun={() => scanResult && void runSurface(scanResult)}
                />
                <div className="grid gap-4 md:grid-cols-2 md:items-start">
                  <TlsDetails data={scanResult ?? undefined} isLoading={loading} />
                  <DnsDetails data={scanResult ?? undefined} isLoading={loading} />
                </div>
                <div className="grid gap-4 md:grid-cols-2 md:items-start">
                  <ActivePanel key={`a-${scanResult?.domain ?? ""}`} data={loading ? undefined : scanResult ?? undefined} onResult={applyActive} />
                  <ReputationPanel data={scanResult ?? undefined} isLoading={loading} />
                </div>
              </div>
              <div className="flex flex-col gap-4 min-w-0 xl:sticky xl:top-0 xl:max-h-[calc(100dvh-9.5rem)]">
                <InfraTable data={scanResult ?? undefined} isLoading={loading} />
                <SecurityStatus
                  id="verificacoes"
                  className="xl:flex-1 xl:min-h-0"
                  checks={scanResult?.checks}
                  isLoading={loading}
                  onlyIssues={issuesOnly}
                  onOnlyIssuesChange={setIssuesOnly}
                />
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* Mapa estático da infraestrutura: só os IPs reais (web e MX); Esc ou o botão fecham */}
      <dialog
        ref={mapDialog}
        aria-labelledby="map-title"
        onClick={(e) => e.target === e.currentTarget && mapDialog.current?.close()}
        className="m-auto w-[min(64rem,calc(100vw-2rem))] max-h-[calc(100dvh-2rem)] rounded-lg border border-line bg-panel p-0 text-fg backdrop:bg-black/70"
      >
        <header className="flex items-start justify-between gap-4 border-b border-line px-4 py-2.5">
          <div className="min-w-0">
            <h2 id="map-title" className="text-[13px] font-semibold">Infraestrutura no mapa</h2>
            <p className="text-xs text-dim mt-0.5 font-mono">{scanResult?.domain}</p>
          </div>
          <button
            type="button"
            onClick={() => mapDialog.current?.close()}
            aria-label="Fechar mapa"
            className="rounded p-1 text-muted hover:text-fg hover:bg-panel-2"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </header>
        <div className="p-4">{scanResult?.geo && <InfraMap geo={scanResult.geo} />}</div>
      </dialog>
    </main>
  );
}

"use client";

import Link from "next/link";
import { ArrowLeft, Printer } from "lucide-react";
import type { CheckStatus, GeoLocation, ScanResult } from "@/types/scan";
import { CATEGORY_LABEL, CATEGORY_ORDER } from "@/components/SecurityStatus";
import { isAnycast } from "@/components/ServerMap";
import { scoreTier } from "@/lib/assets";
import { byDomain, certDaysLeft, diffScans, isOpen } from "@/lib/analytics";
import { remediationFor } from "@/lib/remediation";
import { findings, levelCounts, type Finding } from "@/lib/findings";
import { confidenceLabel } from "@/lib/confidence";
import { coverageNote } from "@/lib/coverage";
import { LEVELS, LEVEL_LABEL, LEVEL_PAPER, levelOf } from "@/lib/severity";
import { plural } from "@/lib/plural";
import { useNowMinute, useScanHistory } from "@/lib/storage/useScanHistory";

/*
 * Relatório editorial (direção C): papel claro, títulos em serifa (Source Serif 4), texto em Inter e
 * dados em JetBrains Mono. Cor só para severidade, na mesma escala da Visão geral (tons para papel).
 */

const STATUS_PAPER: Record<CheckStatus, { label: string; text: string }> = {
  fail: { label: "Falha", text: "text-paper-critical" },
  warn: { label: "Atenção", text: "text-paper-medium" },
  pass: { label: "OK", text: "text-paper-ok" },
  info: { label: "Info", text: "text-paper-faint" },
};

const fmt = (iso: string) =>
  new Date(iso).toLocaleString("pt-BR", { day: "2-digit", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit" });

function Section({ n, title, children, className = "" }: { n?: string; title: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`mt-12 ${className}`}>
      <h2 className="mb-4 flex items-baseline gap-3 border-b border-paper-ink pb-2 font-serif text-xl font-semibold tracking-tight break-after-avoid">
        {n && <span className="font-paper-mono text-xs font-normal text-paper-faint">{n}</span>}
        {title}
      </h2>
      {children}
    </section>
  );
}

function FindingBlock({ f, i }: { f: Finding; i: number }) {
  const l = levelOf(f.impact);
  return (
    <article className="break-inside-avoid border-t border-paper-line pt-5 first:border-0 first:pt-0">
      <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="font-paper-mono text-xs text-paper-faint">{String(i + 1).padStart(2, "0")}</span>
        <h3 className="font-serif text-lg font-semibold leading-snug">{f.check.label}</h3>
        <span className={`text-xs font-semibold ${LEVEL_PAPER[l]}`}>{LEVEL_LABEL[l]}</span>
        <span className="text-xs text-paper-faint">
          {CATEGORY_LABEL[f.check.category]} · {confidenceLabel(f.check.confidence)}
        </span>
      </header>
      <dl className="mt-3 grid gap-x-6 gap-y-3 text-[13px] leading-relaxed sm:grid-cols-[10rem_1fr] print:grid-cols-[10rem_1fr]">
        <dt className="text-xs font-semibold uppercase tracking-wider text-paper-muted">O que encontramos</dt>
        <dd className="font-paper-mono text-xs leading-relaxed break-words">{f.found}</dd>
        <dt className="text-xs font-semibold uppercase tracking-wider text-paper-muted">Como um atacante poderia usar isso</dt>
        <dd className="text-paper-ink/90">{f.attack}</dd>
        {f.fix.length > 0 && (
          <>
            <dt className="text-xs font-semibold uppercase tracking-wider text-paper-muted">Como corrigir</dt>
            <dd>
              <ol className="list-decimal space-y-1 pl-4 marker:text-paper-faint">
                {f.fix.map((step) => <li key={step}>{step}</li>)}
              </ol>
            </dd>
          </>
        )}
      </dl>
    </article>
  );
}

const th = "py-2 pr-3 text-left text-[11px] font-semibold uppercase tracking-wider text-paper-muted";
const td = "py-2 pr-3 align-top";

function Report({ r, previous, nowMinute }: { r: ScanResult; previous?: ScanResult; nowMinute: number }) {
  const tier = scoreTier(r.score);
  const items = findings(r.checks, r);
  const major = items.filter((f) => levelOf(f.impact) !== "low");
  const minor = items.filter((f) => levelOf(f.impact) === "low");
  const counts = levelCounts(r.checks, r);
  const optional = r.checks.filter((c) => isOpen(c.status) && c.optional);
  const kev = (r.vulns ?? []).filter((v) => v.kev);
  const diff = previous ? diffScans(previous, r) : null;
  const certDays = r.tls && nowMinute ? certDaysLeft(r, nowMinute * 60_000) : null;
  const infra: { role: string; g: GeoLocation }[] = r.geo
    ? [...r.geo.servers.map((g) => ({ role: "Web", g })), ...r.geo.mail.map((g) => ({ role: "E-mail (MX)", g }))]
    : [];
  const serious = counts.critical + counts.high;
  let n = 0;
  const sec = () => String(++n).padStart(2, "0");

  return (
    <article className="report-paper mx-auto w-full max-w-[210mm] bg-paper px-8 py-12 font-paper text-paper-ink sm:px-16 print:max-w-none print:px-0 print:py-0">
      {/* capa */}
      <header className="border-b-2 border-paper-ink pb-8">
        <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-paper-muted">AEGIS · Relatório de segurança</p>
        <div className="mt-6 flex flex-wrap items-end justify-between gap-6">
          <div className="min-w-0">
            <h1 className="font-serif text-4xl font-semibold leading-tight tracking-tight break-all">{r.domain}</h1>
            <p className="mt-2 text-sm text-paper-muted">
              Scan de {fmt(r.scannedAt)} · <span className="font-paper-mono">{r.ip}</span>
            </p>
          </div>
          <div className="text-right">
            <p className="font-paper-mono text-6xl font-medium leading-none tabular-nums">
              {r.score}
              <span className="ml-2 font-serif text-3xl text-paper-muted">{r.grade}</span>
            </p>
            <p className="mt-2 text-xs text-paper-muted">de 100 · {tier.label.toLowerCase()}</p>
          </div>
        </div>
      </header>

      {/* resumo */}
      <Section n={sec()} title="Resumo">
        <p className="font-serif text-[17px] leading-relaxed">
          {items.length === 0
            ? "Nenhum problema aberto foi encontrado nas verificações realizadas."
            : `${items.length === 1 ? "Encontramos 1 ponto a corrigir" : `Encontramos ${items.length} pontos a corrigir`}${
                serious === 0 ? ", nenhum de impacto alto ou crítico" : `, ${serious} de impacto alto ou crítico`
              }. `}
          {r.capReason && <>A nota foi limitada pelo achado grave “{r.capReason}”. </>}
          {kev.length > 0 && <>{kev.length === 1 ? "Há 1 vulnerabilidade" : `Há ${kev.length} vulnerabilidades`} do catálogo de exploração ativa (CISA KEV): trate primeiro. </>}
          {diff && (
            <>
              Desde o scan anterior ({fmt(previous!.scannedAt)}), a nota {diff.scoreDelta === 0 ? "não mudou" : `${diff.scoreDelta > 0 ? "subiu" : "caiu"} ${plural(Math.abs(diff.scoreDelta), "ponto")}`}
              , com {plural(diff.fixed.length, "correção", "correções")} e {plural(diff.introduced.length, "problema novo", "problemas novos")}.
            </>
          )}
        </p>
        <ul className="mt-6 grid grid-cols-5 border-y border-paper-line">
          {LEVELS.map((l) => (
            <li key={l} className="border-r border-paper-line px-3 py-3 last:border-r-0">
              <p className="text-[11px] text-paper-muted">{LEVEL_LABEL[l]}</p>
              <p className={`font-paper-mono text-2xl tabular-nums ${counts[l] ? LEVEL_PAPER[l] : "text-paper-faint"}`}>{counts[l]}</p>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-[11px] text-paper-faint">
          Achados abertos por nível de impacto; “OK” conta as verificações aprovadas.
          {certDays !== null && ` Certificado TLS: ${plural(certDays, "dia restante", "dias restantes")}.`}
        </p>
      </Section>

      {/* achados de impacto médio ou maior, no formato de três partes */}
      {major.length > 0 && (
        <Section n={sec()} title="Achados, por impacto">
          <div className="space-y-6">
            {major.map((f, i) => <FindingBlock key={f.check.id} f={f} i={i} />)}
          </div>
        </Section>
      )}

      {/* os de impacto baixo, agrupados */}
      {minor.length > 0 && (
        <Section n={sec()} title="Ajustes de impacto baixo">
          <table className="w-full text-[13px]">
            <thead className="border-b border-paper-line">
              <tr><th className={th}>Achado</th><th className={th}>O que encontramos</th><th className={th}>Como corrigir</th></tr>
            </thead>
            <tbody className="divide-y divide-paper-line">
              {minor.map((f) => (
                <tr key={f.check.id} className="break-inside-avoid">
                  <td className={`${td} w-40 font-medium`}>{f.check.label}</td>
                  <td className={`${td} text-xs text-paper-muted break-words`}>{f.found}</td>
                  <td className={`${td} text-xs`}>{f.fix[0] ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}

      {optional.length > 0 && (
        <Section n={sec()} title="Recomendações opcionais">
          <p className="mb-3 text-xs text-paper-muted">Boas práticas que não corrigem uma falha; para um site pequeno, podem esperar.</p>
          <ul className="space-y-3 text-[13px]">
            {optional.map((c) => (
              <li key={c.id} className="break-inside-avoid">
                <p className="font-medium">{c.label}</p>
                <p className="text-xs text-paper-muted">{c.detail}</p>
                <p className="text-xs">{remediationFor(c, r)}</p>
              </li>
            ))}
          </ul>
        </Section>
      )}

      {kev.length > 0 && (
        <Section n={sec()} title="Vulnerabilidades com exploração ativa">
          <table className="w-full text-[13px]">
            <thead className="border-b border-paper-line">
              <tr><th className={th}>CVE</th><th className={th}>Afeta</th><th className={th}>Corrigido em</th><th className={`${th} text-right`}>CVSS</th></tr>
            </thead>
            <tbody className="divide-y divide-paper-line">
              {kev.map((v) => (
                <tr key={v.id} className="break-inside-avoid">
                  <td className={`${td} font-paper-mono text-xs`}>{v.id}</td>
                  <td className={td}>{v.affects}</td>
                  <td className={`${td} font-paper-mono text-xs`}>{v.fixedIn ?? "—"}</td>
                  <td className={`${td} text-right font-paper-mono text-xs text-paper-critical`}>{v.cvss?.toFixed(1) ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}

      {/* infraestrutura */}
      <Section n={sec()} title="Infraestrutura">
        {infra.length > 0 && (
          <table className="mb-6 w-full text-[13px]">
            <thead className="border-b border-paper-line">
              <tr><th className={th}>Função</th><th className={th}>Host / IP</th><th className={th}>Provedor</th><th className={th}>País</th></tr>
            </thead>
            <tbody className="divide-y divide-paper-line">
              {infra.map(({ role, g }) => (
                <tr key={`${role}-${g.ip}`}>
                  <td className={`${td} text-paper-muted`}>{role}</td>
                  <td className={`${td} font-paper-mono text-xs`}>{g.host && <span className="block">{g.host}</span>}{g.ip}</td>
                  <td className={td}>
                    {g.org || "desconhecido"}
                    <span className="block font-paper-mono text-[11px] text-paper-muted">
                      {g.asn ? `AS${g.asn}` : ""}{isAnycast(g) ? `${g.asn ? " · " : ""}borda anycast/CDN` : ""}
                    </span>
                  </td>
                  <td className={`${td} font-paper-mono text-xs`}>{g.countryCode || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-[13px]">
          {r.tls ? (
            <>
              <dt className="text-paper-muted">Certificado</dt><dd>{r.tls.issuer}</dd>
              <dt className="text-paper-muted">Validade</dt>
              <dd className="font-paper-mono text-xs">{new Date(r.tls.validFrom).toLocaleDateString("pt-BR")} a {new Date(r.tls.validTo).toLocaleDateString("pt-BR")}</dd>
              <dt className="text-paper-muted">Protocolo</dt><dd className="font-paper-mono text-xs">{r.tls.protocol}{r.tls.cipher ? ` · ${r.tls.cipher}` : ""}</dd>
            </>
          ) : (
            <><dt className="text-paper-muted">HTTPS</dt><dd className="text-paper-critical">indisponível</dd></>
          )}
          <dt className="text-paper-muted">SPF</dt><dd className="font-paper-mono text-xs break-all">{r.dns.spf ?? "ausente"}</dd>
          <dt className="text-paper-muted">DMARC</dt><dd className="font-paper-mono text-xs break-all">{r.dns.dmarc ?? "ausente"}</dd>
          <dt className="text-paper-muted">MX</dt><dd className="font-paper-mono text-xs break-all">{r.dns.mx.length ? r.dns.mx.join(", ") : "nenhum"}</dd>
          <dt className="text-paper-muted">CAA</dt><dd className="font-paper-mono text-xs break-all">{r.dns.caa.length ? [...new Set(r.dns.caa)].join(", ") : "nenhum"}</dd>
        </dl>
      </Section>

      {r.reputation && r.reputation.length > 0 && (
        <Section n={sec()} title="Reputação">
          <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-[13px]">
            {r.reputation.map((e) => (
              <div key={`${e.list}-${e.target}`} className="contents">
                <dt className="text-paper-muted">{e.list}</dt>
                <dd className={e.status === "listed" ? "text-paper-critical" : e.status === "clean" ? "" : "text-paper-medium"}>
                  {e.status === "clean" ? "limpo" : e.status === "listed" ? "listado" : "não consultado"}
                  {e.detail && <span className="text-xs text-paper-muted"> · {e.detail.replace(/^não consultado:\s*/i, "")}</span>}
                </dd>
              </div>
            ))}
          </dl>
        </Section>
      )}

      {/* o que o scan cobre e o que não cobre */}
      <aside className="mt-12 break-inside-avoid border border-paper-line bg-paper-2 px-5 py-4 text-xs leading-relaxed text-paper-muted">
        <p className="mb-1 font-serif text-sm font-semibold text-paper-ink">Cobertura e limites deste scan</p>
        <p>
          Verificações passivas: só requisições GET a recursos públicos (DNS, TLS, headers e páginas), sem login, formulários,
          payloads ou listas de caminhos. Testes ativos só depois de verificar a propriedade do domínio. “Observado” é lido direto
          de uma resposta pública; “inferido” é deduzido da versão anunciada; “confirmado” tem evidência que limita a nota.
          {r.vulnCoverage?.wordpress === "nvd" && <> A {coverageNote(r.vulnCoverage)}.</>}
          {(r.vulnTotals?.lowConfidence ?? 0) > 0 && (
            <> {plural(r.vulnTotals!.lowConfidence!, "CVE sem faixa de versão no NVD ficou", "CVEs sem faixa de versão no NVD ficaram")} fora da nota (baixa confiança).</>
          )}
        </p>
      </aside>

      {/* todas as verificações */}
      <Section n={sec()} title="Todas as verificações">
        <div className="columns-1 gap-10 sm:columns-2 print:columns-2">
          {CATEGORY_ORDER.map((cat) => {
            const list = r.checks.filter((c) => c.category === cat);
            if (!list.length) return null;
            return (
              <section key={cat} className="mb-5 break-inside-avoid">
                <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-paper-muted">{CATEGORY_LABEL[cat]}</h3>
                <ul className="space-y-1.5">
                  {list.map((c) => (
                    <li key={c.id} className="text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <span>{c.label}</span>
                        <span className={`shrink-0 text-[11px] font-medium ${STATUS_PAPER[c.status].text}`}>{STATUS_PAPER[c.status].label}</span>
                      </div>
                      {/* evidência de cada verificação, inclusive as "Info" */}
                      {c.detail && <p className="text-[11px] leading-snug text-paper-muted break-words">{c.detail}</p>}
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
      </Section>

      <footer className="mt-12 flex justify-between gap-4 border-t border-paper-line pt-3 text-[10px] text-paper-faint">
        <span>AEGIS · {r.domain}</span>
        <span>Gerado em {nowMinute ? fmt(new Date(nowMinute * 60_000).toISOString()) : "—"} · reflete o momento do scan</span>
      </footer>
    </article>
  );
}

/**
 * Por que `/report?d=<domínio>` não vaza relatórios entre usuários: o relatório é montado aqui, no
 * cliente, a partir do histórico em localStorage deste navegador (useScanHistory). Não existe API que
 * guarde ou devolva relatórios; trocar o domínio na URL só encontra scans que o próprio visitante fez.
 * Se os relatórios passarem a ser persistidos no servidor, a URL precisa virar um ID aleatório não
 * adivinhável com controle de acesso ao dono do scan.
 */
export default function ReportView({ domain }: { domain: string }) {
  const history = useScanHistory();
  const nowMinute = useNowMinute();
  const scans = byDomain(history).get(domain.toLowerCase());
  const r = scans?.[scans.length - 1];
  const previous = scans && scans.length > 1 ? scans[scans.length - 2] : undefined;

  return (
    <main className="min-h-dvh bg-canvas px-3 py-6 sm:py-10 print:bg-white print:p-0">
      <div className="mx-auto mb-4 flex max-w-[210mm] items-center justify-between gap-3 print:hidden">
        <Link href={r ? `/?d=${encodeURIComponent(r.domain)}` : "/"} className="inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
          <ArrowLeft size={16} /> Voltar
        </Link>
        {r && (
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 rounded bg-accent px-3.5 py-2 text-sm font-medium text-canvas hover:bg-white"
          >
            <Printer size={16} /> Salvar PDF
          </button>
        )}
      </div>
      {r ? (
        <Report r={r} previous={previous} nowMinute={nowMinute} />
      ) : (
        <div className="mx-auto max-w-[210mm] rounded-lg border border-dashed border-line-strong bg-panel px-6 py-16 text-center">
          <p className="text-sm text-fg">{!nowMinute ? "Carregando…" : `Nenhum scan de ${domain || "domínio"} neste navegador`}</p>
          <p className="mt-1 text-xs text-dim">Escaneie o domínio na Visão geral e volte aqui para gerar o relatório.</p>
        </div>
      )}
    </main>
  );
}

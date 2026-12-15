export type CheckStatus = "pass" | "warn" | "fail" | "info";

export type CheckCategory =
  | "tls"
  | "transport"
  | "headers"
  | "cookies"
  | "dns"
  | "email"
  | "vulns"
  | "reputation"
  | "surface"
  | "cms"
  | "exposure";

export type Severity = "critical" | "high" | "medium" | "low";

export type Grade = "A" | "B" | "C" | "D" | "F";

export type Confidence = "confirmed" | "observed" | "inferred" | "inconclusive";

export interface SecurityCheck {
  id: string;
  category: CheckCategory;
  label: string;
  status: CheckStatus;
  detail: string;
  weight: number;
  /** achado grave: a nota final não passa deste valor (só vale com confidence "confirmed", ver scoring.ts) */
  cap?: number;
  /**
   * De onde vem a certeza do achado:
   * - "observed": lido direto de uma resposta pública (DNS, headers, TLS, páginas): DMARC, SPF, CAA…
   * - "inferred": deduzido, não visto (ex.: CVE pela versão anunciada);
   * - "confirmed": evidência coletada que basta para limitar a nota (conteúdo de arquivo validado,
   *   blocklist, porta aberta, CNAME órfão; ver scoring.ts);
   * - "inconclusive": a ausência não pode ser provada (ex.: DKIM, cujo seletor não é enumerável).
   * Ausente = scan salvo antes desta classificação; a interface mostra "—", nunca "inferido".
   */
  confidence?: Confidence;
  /** boa prática opcional (ex.: security.txt, MTA-STS em site pequeno): aparece à parte no relatório */
  optional?: boolean;
}

export interface TlsVersionSupport {
  version: "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3";
  supported: boolean;
  cipher?: string;
}

export interface TlsInfo {
  valid: boolean;
  error?: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  protocol: string;
  altNames: string[];
  /* --- campos do scan aprofundado (opcionais em scans antigos) --- */
  cipher?: string;
  keyType?: string;
  keyBits?: number;
  signatureAlgorithm?: string;
  chain?: string[];
  ocspStapled?: boolean;
  versions?: TlsVersionSupport[];
}

export interface DnsInfo {
  spf: string | null;
  dmarc: string | null;
  mx: string[];
  caa: string[];
  /** DMARC herdado do domínio organizacional (RFC 7489 §6.6.3) */
  dmarcFrom?: string;
  /** CAA herdado de um domínio pai (RFC 8659 §3) */
  caaFrom?: string;
  /** plataforma que controla o DNS (ex.: vercel.app) */
  platform?: string | null;
}

export interface EmailInfo {
  spf: {
    record: string | null;
    all: "+all" | "~all" | "-all" | "?all" | null;
    lookups: number;
    includes: string[];
  };
  dmarc: {
    record: string | null;
    policy: string | null;
    subdomainPolicy: string | null;
    pct: number;
    reporting: boolean;
    /** registro veio do domínio organizacional; vale a política sp (ou p) */
    inheritedFrom?: string;
  };
  /** seletores com chave DKIM ativa */
  dkim: string[];
  /** seletores com registro DKIM de "p=" vazio: chave revogada (RFC 6376 §3.6.1), higiene normal, não falha */
  dkimRevoked?: string[];
  /** quantos seletores DKIM foram consultados */
  dkimTried?: number;
  /** provedores de e-mail reconhecidos pelo MX/SPF e se o seletor padrão deles é conhecido */
  mailProviders?: { name: string; selectors: string[]; fixed: boolean }[];
  /** domínio consultado (para citar os registros nos textos) */
  domain?: string;
  mtaSts: { record: boolean; mode: string | null };
  tlsRpt: boolean;
  dnssec: boolean | null;
  /** DNS controlado por uma plataforma (ex.: vercel.app): SPF/DMARC fora do alcance do dono */
  platform?: string | null;
}

export interface Technology {
  name: string;
  version?: string;
  category: "server" | "language" | "framework" | "cms" | "plugin" | "theme" | "library" | "cdn" | "hosting";
  /** de onde veio a detecção (header, meta, script…) */
  evidence: string;
  /**
   * Onde a versão apareceu (ex.: "meta generator", "?ver= em /wp-includes/", "feed RSS").
   * Mais de uma fonte concordando = versão corroborada (ver scoring.ts).
   */
  versionSources?: string[];
}

export interface Vulnerability {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  cvss?: number;
  /** nome + versão da tecnologia afetada */
  affects: string;
  fixedIn?: string;
  /** está no catálogo CISA KEV (exploração ativa confirmada) */
  kev: boolean;
  url: string;
  /**
   * "low": o NVD lista o produto como vulnerável sem nenhuma faixa de versão ("todas as versões").
   * Fica num balde à parte para auditoria: sempre inferido, não entra nos totais nem na nota.
   */
  confidence?: "low";
}

export interface VulnTotals {
  total: number;
  kev: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** CVEs de baixa confiança (sem faixa de versão no NVD), fora dos totais acima */
  lowConfidence?: number;
}

export interface VulnCoverage {
  /**
   * "wordfence": core, plugins e temas consultados no índice da Wordfence Intelligence.
   * "nvd": sem índice; só o core foi consultado (no NVD) e a cobertura de plugins/temas é limitada.
   */
  wordpress: "wordfence" | "nvd";
  /** data dos dados do índice */
  updated?: string | null;
}

export interface WpComponent {
  slug: string;
  /** do ?ver= dos assets: costuma ser a versão do plugin/tema, mas é inferência */
  version?: string;
}

/** Checagens passivas de WordPress (GET em URLs públicas conhecidas, sem wordlist) */
export interface WpInfo {
  /** raiz do WordPress no site (pode ser uma subpasta) */
  root: string;
  plugins: WpComponent[];
  themes: WpComponent[];
  users: {
    /** por onde a lista de usuários vazou */
    exposed: ("rest" | "author")[];
    /** total informado pela API REST (X-WP-Total) ou quantos foram vistos */
    count: number;
    /** logins/slugs; mascarados (ad***) se o domínio não foi verificado */
    logins: string[];
    masked: boolean;
  };
  xmlrpc: boolean;
  readme: boolean;
  license: boolean;
  debugLog: boolean;
  uploadsListing: boolean;
}

export interface ReputationEntry {
  list: string;
  target: string;
  status: "clean" | "listed" | "unavailable" | "not_configured";
  detail?: string;
}

export interface Subdomain {
  name: string;
  ips: string[];
  cname?: string;
  /** IP interno publicado no DNS */
  privateIp?: boolean;
  takeover?: { service: string; reason: string };
  /** CNAME para um nome que não existe (sem risco de takeover conhecido) */
  dangling?: boolean;
  interesting?: boolean;
}

export interface SurfaceInfo {
  source: string;
  total: number;
  /** quantos foram resolvidos/analisados (há um limite por scan) */
  analyzed: number;
  subdomains: Subdomain[];
  error?: string;
}

export interface OpenPort {
  port: number;
  service: string;
  risk: Severity | "info";
}

export interface ExposedPath {
  path: string;
  label: string;
  severity: Severity;
  status: number;
}

export interface ActiveInfo {
  scannedAt: string;
  ports: OpenPort[];
  portsTested: number;
  /** varredura de portas pulada: o IP é de uma CDN/hospedagem compartilhada (nome do provedor) */
  portsSkipped?: string;
  exposed: ExposedPath[];
  pathsTested: number;
}

export interface GeoLocation {
  ip: string;
  lat: number;
  lon: number;
  city: string;
  region: string;
  country: string;
  countryCode: string;
  org: string;
  asn: number | null;
  /** hostname associado (ex.: servidor MX) */
  host?: string;
}

export interface GeoInfo {
  /** servidores web do domínio */
  servers: GeoLocation[];
  /** servidores de e-mail (MX) */
  mail: GeoLocation[];
  /** de onde o AEGIS fez o scan */
  origin: GeoLocation | null;
}

export interface ScanResult {
  domain: string;
  ip: string;
  ips: string[];
  finalUrl: string;
  redirects: string[];
  scannedAt: string;
  durationMs: number;
  score: number;
  grade: Grade;
  tls: TlsInfo | null;
  dns: DnsInfo;
  checks: SecurityCheck[];
  /** opcional: scans salvos antes da geolocalização não têm este campo */
  geo?: GeoInfo;
  /* --- scan aprofundado (opcionais em scans antigos) --- */
  email?: EmailInfo;
  tech?: Technology[];
  /** até 15 CVEs por tecnologia (as mais graves); os totais reais ficam em vulnTotals */
  vulns?: Vulnerability[];
  vulnTotals?: VulnTotals;
  wordpress?: WpInfo;
  /** de onde vieram as vulnerabilidades de WordPress (scans antigos não têm este campo) */
  vulnCoverage?: VulnCoverage;
  /** CVEs sem faixa de versão no NVD (baixa confiança, até 20): não afetam a nota */
  vulnsLowConfidence?: Vulnerability[];
  reputation?: ReputationEntry[];
  securityTxt?: boolean;
  surface?: SurfaceInfo;
  active?: ActiveInfo;
  /** motivo, se a nota foi limitada por um achado grave */
  capReason?: string;
}

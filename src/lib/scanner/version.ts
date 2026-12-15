/**
 * Comparação de versões tolerante aos formatos que aparecem em banners, CPEs do NVD e feeds de CVE:
 *   "6.9.4" < "6.10"          (segmentos numéricos, não lexicográficos)
 *   "6.9" == "6.9.0"           (segmento ausente vale 0)
 *   "6.9-beta1" < "6.9-rc1" < "6.9"   (pré-lançamento vem antes do lançamento)
 *   "1.0.2" < "1.0.2k"         (letra depois do número, como no OpenSSL, é pós-lançamento)
 */

const PRE: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, pre: 3, preview: 3, rc: 4 };

type Token = number | string;

function tokens(v: string): Token[] {
  const out: Token[] = [];
  for (const part of v.trim().toLowerCase().split(/[._\-+~:]/)) {
    for (const m of part.matchAll(/\d+|[a-z]+/g)) out.push(/^\d/.test(m[0]) ? Number(m[0]) : m[0]);
  }
  return out;
}

const isPre = (t: Token | undefined) => typeof t === "string" && t in PRE;

/** <0 se a < b, 0 se iguais, >0 se a > b */
export function compareVersions(a: string, b: string): number {
  const ta = tokens(a);
  const tb = tokens(b);
  for (let i = 0; i < Math.max(ta.length, tb.length); i++) {
    // segmento numérico ausente vale 0 ("6.9" == "6.9.0")
    const x = ta[i] ?? (typeof tb[i] === "number" ? 0 : undefined);
    const y = tb[i] ?? (typeof ta[i] === "number" ? 0 : undefined);
    if (x === y) continue;
    // um lado acabou diante de um rótulo: pré-lançamento fica abaixo, letra de pós-lançamento acima
    if (x === undefined) return isPre(y) ? 1 : -1;
    if (y === undefined) return isPre(x) ? -1 : 1;
    if (typeof x === "number" && typeof y === "number") return x - y;
    if (typeof x === "number") return 1; // número > qualquer rótulo na mesma posição
    if (typeof y === "number") return -1;
    if (isPre(x) && isPre(y)) return PRE[x] - PRE[y];
    if (isPre(x)) return -1;
    if (isPre(y)) return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

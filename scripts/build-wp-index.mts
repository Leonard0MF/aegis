/**
 * Gera data/wp-index.json a partir do feed da Wordfence Intelligence (v3).
 * Roda na GitHub Action diária (.github/workflows/wp-index.yml), nunca no build da Vercel.
 *
 *   WORDFENCE_API_KEY=... node scripts/build-wp-index.mts [--feed scanner|production] [--max-mb 4]
 *
 * Só grava o arquivo se tudo der certo (download, formato e tamanho). Em qualquer falha sai com código ≠ 0
 * e o índice anterior fica intacto.
 */
import { renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { reduceFeed } from "../src/lib/scanner/wpindex.ts";

const arg = (name: string, def: string) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : def;
};
const feed = arg("feed", "scanner");
const maxBytes = Number(arg("max-mb", "4")) * 1024 * 1024;
const key = process.env.WORDFENCE_API_KEY;
if (!key) {
  console.error("WORDFENCE_API_KEY não definida");
  process.exit(1);
}

const started = Date.now();
const res = await fetch(`https://www.wordfence.com/api/intelligence/v3/vulnerabilities/${feed}`, {
  headers: { Authorization: `Bearer ${key}`, Accept: "application/json" },
  signal: AbortSignal.timeout(10 * 60_000),
});
if (!res.ok) {
  console.error(`Wordfence respondeu HTTP ${res.status}`);
  process.exit(1);
}
const text = await res.text();
const downloadMs = Date.now() - started;

const index = reduceFeed(JSON.parse(text), feed);
const out = JSON.stringify(index);
const bytes = Buffer.byteLength(out);
const plugins = Object.keys(index.plugins).length;
const themes = Object.keys(index.themes).length;
console.log(
  `feed ${feed}: ${(Buffer.byteLength(text) / 1e6).toFixed(1)} MB em ${(downloadMs / 1000).toFixed(1)} s · ` +
    `${index.records} registros · core ${index.core.length} · ${plugins} plugins · ${themes} temas · ` +
    `índice ${(bytes / 1e6).toFixed(2)} MB`,
);
if (bytes > maxBytes) {
  console.error(`Índice com ${(bytes / 1e6).toFixed(2)} MB passa do limite de ${maxBytes / 1024 / 1024} MB: nada foi gravado`);
  process.exit(3);
}

const dest = join(process.cwd(), "data", "wp-index.json");
writeFileSync(`${dest}.tmp`, out);
renameSync(`${dest}.tmp`, dest);

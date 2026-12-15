import localFont from "next/font/local";

/*
 * Fontes servidas pelo próprio domínio (pacotes @fontsource): sem requisição ao Google no build nem no
 * navegador, e compatível com a CSP font-src 'self'.
 * App (console): IBM Plex Sans + IBM Plex Mono. Relatório (editorial): Source Serif 4 + Inter + JetBrains Mono.
 */

export const plexSans = localFont({
  variable: "--font-plex-sans",
  display: "swap",
  src: [
    { path: "../../node_modules/@fontsource/ibm-plex-sans/files/ibm-plex-sans-latin-400-normal.woff2", weight: "400" },
    { path: "../../node_modules/@fontsource/ibm-plex-sans/files/ibm-plex-sans-latin-500-normal.woff2", weight: "500" },
    { path: "../../node_modules/@fontsource/ibm-plex-sans/files/ibm-plex-sans-latin-600-normal.woff2", weight: "600" },
  ],
});

export const plexMono = localFont({
  variable: "--font-plex-mono",
  display: "swap",
  src: [
    { path: "../../node_modules/@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2", weight: "400" },
    { path: "../../node_modules/@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-500-normal.woff2", weight: "500" },
  ],
});

export const serif = localFont({
  variable: "--font-source-serif",
  display: "swap",
  weight: "200 900",
  src: "../../node_modules/@fontsource-variable/source-serif-4/files/source-serif-4-latin-wght-normal.woff2",
});

export const inter = localFont({
  variable: "--font-inter",
  display: "swap",
  weight: "100 900",
  src: "../../node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2",
});

export const jetMono = localFont({
  variable: "--font-jet-mono",
  display: "swap",
  weight: "100 800",
  src: "../../node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2",
});

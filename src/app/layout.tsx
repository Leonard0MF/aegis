import type { Metadata } from "next";
import { inter, jetMono, plexMono, plexSans, serif } from "./fonts";
import { connection } from "next/server";
import "./globals.css";

export const metadata: Metadata = {
  title: "AEGIS · scanner de segurança",
  description: "Scanner de segurança de domínios: TLS, headers, cookies e DNS",
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // renderização por requisição: o Next precisa ler o nonce da CSP (src/proxy.ts) para aplicá-lo aos scripts
  await connection();
  return (
    <html
      lang="pt-BR"
      className={`${plexSans.variable} ${plexMono.variable} ${serif.variable} ${inter.variable} ${jetMono.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col bg-canvas text-fg">{children}</body>
    </html>
  );
}

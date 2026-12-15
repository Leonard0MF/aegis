import { describe, expect, it } from "vitest";
import type { Technology, Vulnerability } from "@/types/scan";
import { bannerVulns } from "./banner";

const vuln = (affects: string) => ({ id: "CVE-1", aliases: [], summary: "", severity: "high", affects, kev: false, url: "" }) as Vulnerability;
const tech: Technology[] = [
  { name: "nginx", version: "1.18.0", category: "server", evidence: "header server: nginx/1.18.0 (Ubuntu)" },
  { name: "WordPress", version: "6.9.4", category: "cms", evidence: "meta generator: WordPress 6.9.4" },
  { name: "PHP", version: "8.1.2", category: "language", evidence: "header x-powered-by: PHP/8.1.2" },
];

describe("bannerVulns (aviso de backport)", () => {
  it("não aparece para CVEs de WordPress", () => {
    expect(bannerVulns(tech, [vuln("WordPress 6.9.4")])).toBe(false);
  });
  it("aparece para software do banner (nginx, PHP)", () => {
    expect(bannerVulns(tech, [vuln("nginx 1.18.0")])).toBe(true);
    expect(bannerVulns(tech, [vuln("WordPress 6.9.4"), vuln("PHP 8.1.2")])).toBe(true);
  });
});

import { describe, expect, it } from "vitest";
import { compareVersions as cmp } from "./version";

describe("compareVersions", () => {
  it("compara segmentos como números", () => {
    expect(cmp("6.9.4", "6.10")).toBeLessThan(0);
    expect(cmp("6.10", "6.9.4")).toBeGreaterThan(0);
    expect(cmp("1.12.4", "3.5.0")).toBeLessThan(0);
  });
  it("segmento ausente vale 0", () => {
    expect(cmp("6.9", "6.9.0")).toBe(0);
    expect(cmp("6.9", "6.9.0.1")).toBeLessThan(0);
  });
  it("pré-lançamento vem antes do lançamento", () => {
    expect(cmp("6.9-beta1", "6.9")).toBeLessThan(0);
    expect(cmp("6.9-beta2", "6.9-rc1")).toBeLessThan(0);
    expect(cmp("6.9-RC1", "6.9.0")).toBeLessThan(0);
    expect(cmp("6.9-rc1", "6.8.9")).toBeGreaterThan(0);
  });
  it("letra de pós-lançamento (OpenSSL) vem depois", () => {
    expect(cmp("1.0.2k", "1.0.2")).toBeGreaterThan(0);
    expect(cmp("1.0.2k", "1.0.2l")).toBeLessThan(0);
    expect(cmp("1.0.2k", "1.0.3")).toBeLessThan(0);
  });
});

import { describe, expect, it } from "vitest";
import { reputationChecks, spamhausConfig, spamhausHowTo } from "./reputation";

describe("Spamhaus: DQS, resolvedor próprio ou público", () => {
  it("com chave DQS usa a zona dq.spamhaus.net", () => {
    const c = spamhausConfig({ SPAMHAUS_DQS_KEY: "abcdefghijklmnopqrstuvwxyz" });
    expect(c.mode).toBe("dqs");
    expect(c.zone("dbl")).toBe("abcdefghijklmnopqrstuvwxyz.dbl.dq.spamhaus.net");
    expect(c.zone("zen")).toBe("abcdefghijklmnopqrstuvwxyz.zen.dq.spamhaus.net");
  });
  it("chave com caracteres fora do formato é ignorada (não entra no nome DNS)", () => {
    expect(spamhausConfig({ SPAMHAUS_DQS_KEY: "abc.evil.com/x" }).mode).toBe("public");
  });
  it("resolvedor próprio por IP", () => {
    expect(spamhausConfig({ SPAMHAUS_RESOLVER: "203.0.113.5, lixo" }).mode).toBe("resolver");
  });
  it("sem configuração, explica o motivo e como resolver", () => {
    const howTo = spamhausHowTo("public");
    expect(howTo).toContain("recusa consultas vindas de resolvedores DNS públicos");
    expect(howTo).toContain("SPAMHAUS_DQS_KEY");
  });
  it("check cita o que não foi consultado", () => {
    const [c] = reputationChecks([
      { list: "SURBL", target: "x.com", status: "clean" },
      { list: "Spamhaus DBL", target: "x.com", status: "not_configured", detail: "…" },
    ]);
    expect(c.detail).toBe("Limpo em SURBL · não consultado: Spamhaus DBL");
  });
});

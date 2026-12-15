import { describe, expect, it } from "vitest";
import { plural, word } from "./plural";

describe("plural", () => {
  it("singular só para 1", () => {
    expect(plural(1, "falha")).toBe("1 falha");
    expect(plural(0, "falha")).toBe("0 falhas");
    expect(plural(2, "ponto de atenção", "pontos de atenção")).toBe("2 pontos de atenção");
    expect(word(1, "dia")).toBe("dia");
  });
});

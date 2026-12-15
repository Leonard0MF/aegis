import type { Confidence } from "@/types/scan";

/** Rótulos dos níveis de confiança (ver SecurityCheck.confidence). Sem nível = scan antigo: "—". */
export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  confirmed: "confirmado",
  observed: "observado",
  inferred: "inferido",
  inconclusive: "inconclusivo",
};

export const confidenceLabel = (c?: Confidence) => (c ? CONFIDENCE_LABEL[c] : "—");

/**
 * "1 falha", "0 falhas", "3 falhas". Em português o zero vai no plural.
 * `many` omitido = `one` + "s".
 */
export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Só a palavra, para quando o número é renderizado à parte */
export const word = (n: number, one: string, many = `${one}s`) => (n === 1 ? one : many);

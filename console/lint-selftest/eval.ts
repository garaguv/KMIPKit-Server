// src/lib/example.ts breaks no-eval
export const example = (text: string): unknown => eval(text);

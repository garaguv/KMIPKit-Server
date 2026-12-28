// src/lib/example.ts breaks no-new-func
export const example = (text: string): unknown => new Function(text);

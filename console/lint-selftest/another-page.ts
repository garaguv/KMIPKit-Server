// src/features/example/example.ts breaks no-restricted-globals: navigate
export const example = (text: string) => window.open(text);

// src/lib/example.ts breaks no-implied-eval
export const example = () => setTimeout("example()", 1);

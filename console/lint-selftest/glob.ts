// src/features/example/example.ts breaks no-restricted-syntax: dynamicImport
export const example = import.meta.glob("../objects/*.tsx");

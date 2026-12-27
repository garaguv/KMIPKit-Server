// src/ui/Example/example.ts breaks no-restricted-globals: fetch
export const example = () => globalThis.fetch("/api/v1/session");

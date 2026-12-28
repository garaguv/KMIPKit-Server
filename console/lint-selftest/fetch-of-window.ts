// src/app/example.ts breaks no-restricted-globals: fetch
export const example = () => window.fetch("/api/v1/session");

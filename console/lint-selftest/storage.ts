// src/api/example.ts breaks no-restricted-globals: storage
export const example = () => localStorage.getItem("example");

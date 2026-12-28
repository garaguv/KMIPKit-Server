import { toBase64 } from "./bytes";

/** The shortest password that the server takes, in characters. */
export const shortestPassword = 8;

const iterations = 600_000;

/**
 * What the configuration keeps of a password: `$pbkdf2-sha256$i=600000$<salt>$<hash>`, as `password_hash` is in
 * the contract. It is made here so that the password does not leave the browser. It takes a moment, on purpose.
 */
export async function passwordHash(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256,
  );
  const text = (bytes: Uint8Array) => toBase64(bytes).replace(/=+$/, "");
  return `$pbkdf2-sha256$i=${iterations}$${text(salt)}$${text(new Uint8Array(bits))}`;
}

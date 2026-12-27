import type { useTexts } from "../texts";

/**
 * What a text has to be, besides a text: an address and a port, with an IP address or with a name too; a
 * SHA-256; a path from the root of the disk.
 */
export type TextKind = "address" | "ip-address" | "sha256" | "whole-path";

export interface TextLimits {
  kind?: TextKind | undefined;
  /** A regular expression that the whole text fits. */
  pattern?: string | undefined;
  /** In UTF-8. */
  maxBytes?: number | undefined;
}

/** What is wrong with a text, in words. An empty one is only that nothing is written. */
export function wrongIn(
  text: string,
  { kind, pattern, maxBytes }: TextLimits,
  t: ReturnType<typeof useTexts>["textInput"],
): string | undefined {
  if (text === "") return undefined;
  const bytes = new TextEncoder().encode(text).length;
  if (maxBytes !== undefined && bytes > maxBytes) return t.tooLong(maxBytes, bytes);
  if (pattern !== undefined && !new RegExp(`^(?:${pattern})$`, "u").test(text)) return t.pattern;
  switch (kind) {
    case "address":
    case "ip-address": {
      // `[::]:5696`, or what has no `:` but the one of the port.
      const [, six, host = "", port = ""] = /^(?:\[([^\]]+)\]|([^:[\]]+)):(\d+)$/.exec(text) ?? [];
      if (port === "") return t.address;
      if (Number(port) > 65_535) return t.port;
      if (six !== undefined) return URL.canParse(`http://[${six}]`) ? undefined : t.address;
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && URL.canParse(`http://${host}`))
        return undefined;
      if (kind === "ip-address") return t.ipAddress;
      return /^[\w.-]+$/.test(host) && URL.canParse(`http://${host}`) ? undefined : t.address;
    }
    case "sha256": {
      const digits = text.replaceAll(":", "");
      if (!/^[0-9a-f]*$/i.test(digits)) return t.hexadecimal;
      return digits.length === 64 ? undefined : t.sha256(digits.length);
    }
    case "whole-path":
      return text.startsWith("/") ? undefined : t.wholePath;
    case undefined:
      return undefined;
  }
}

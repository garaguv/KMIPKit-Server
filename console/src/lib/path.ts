/** A path of the console, as the type of what is written in the code. */
export type ConsolePath = `/${string}`;

const here = "http://console.invalid";

/** Whether an address stays in the console. It asks the reader of addresses of the browser, which is the one that would follow it. */
export function isConsolePath(address: string): address is ConsolePath {
  if (!address.startsWith("/") || !URL.canParse(address, here)) return false;
  return new URL(address, here).origin === here;
}

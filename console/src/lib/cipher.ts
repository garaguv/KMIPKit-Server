/** An algorithm and its bits, as they are read together: "AES 256". `null` if neither is known. */
export const cipherOf = ({
  algorithm,
  length,
}: {
  algorithm: string | null;
  length: number | null;
}) => [algorithm, length].filter((it) => it !== null).join(" ") || null;

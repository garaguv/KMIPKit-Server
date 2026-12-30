import { exactKind, type KindOfObject } from "#lib/objectKind";
import { useNamed } from "#i18n";

import { Icon, type IconName } from "../Icon/Icon";
import { Tooltip } from "../Tooltip/Tooltip";
import styles from "./ObjectKind.module.css";

export interface ObjectKindProps {
  /** What the server says of it. */
  object: KindOfObject;
  /** The name of KMIP is shown by the mouse alone: in the rows of a table. */
  passing?: boolean | undefined;
}

const icons: Readonly<Partial<Record<string, IconName>>> = {
  Certificate: "certificate",
  CertificateRequest: "certificate",
  OpaqueObject: "opaque",
  PGPKey: "lock",
  PrivateKey: "lock",
  PublicKey: "public",
  SecretData: "password",
  SplitKey: "key-pair",
  SymmetricKey: "objects",
};

/** Exactly what an object is: its type in the language of the page, and which one of it: "Symmetric key · AES-256". */
export function ObjectKind({ object, passing = false }: ObjectKindProps) {
  const named = useNamed();
  const { object_type: type, secret_data_type: secret } = object;
  const exact = secret === null ? exactKind(object) : named("secret_data", secret, secret);
  return (
    <span className={styles.kind}>
      <Icon name={icons[type] ?? "opaque"} />
      <span>
        <Tooltip hint={type} quiet passing={passing}>
          {named("type", type, type)}
        </Tooltip>
        {exact !== null && (
          <>
            {" "}
            <span className={styles.exact}>{`· ${exact}`}</span>
          </>
        )}
      </span>
    </span>
  );
}

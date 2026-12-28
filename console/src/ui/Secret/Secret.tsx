import { Icon } from "../Icon/Icon";
import { Identifier } from "../Identifier/Identifier";
import { useTexts } from "../texts";
import styles from "./Secret.module.css";

export interface SecretProps {
  /** Whether there is one. */
  set: boolean;
  /** Its place in the configuration, as the server says it (`from`): `clients[2].users[0].password_hash`. */
  from?: string | undefined;
}

/** In the place of a secret: that it is set, and where it comes from. The server never gives the value, and this takes none. */
export function Secret({ set, from }: SecretProps) {
  const t = useTexts();
  return (
    <span className={styles.secret}>
      <Icon name={set ? "lock" : "circle"} />
      {set ? t.secret.set : t.secret.notSet}
      {from !== undefined && <Identifier>{from}</Identifier>}
    </span>
  );
}

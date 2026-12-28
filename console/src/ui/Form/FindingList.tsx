import { Alert } from "../Alert/Alert";
import { Code } from "../Code/Code";
import { Text } from "../Text/Text";
import type { Finding } from "./findings";
import styles from "./Form.module.css";

export interface FindingListProps {
  tone: "danger" | "warning";
  title: string;
  findings: readonly Finding[];
  /** Goes to the control of that place. */
  onGo: (path: string) => void;
}

/** What the server says of a form, each with its place, which takes there. Only for Form. */
export function FindingList({ tone, title, findings, onGo }: FindingListProps) {
  return (
    <Alert tone={tone} title={title}>
      <ul className={styles.findings}>
        {findings.map(({ path, why }) => (
          <li key={`${path ?? ""} ${why}`}>
            {path !== null && (
              <>
                <button
                  type="button"
                  className={styles.place}
                  onClick={() => {
                    onGo(path);
                  }}
                >
                  <Code>{path}</Code>
                </button>{" "}
              </>
            )}
            <Text inline fromServer>
              {why}
            </Text>
          </li>
        ))}
      </ul>
    </Alert>
  );
}

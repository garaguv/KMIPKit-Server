import { Code } from "../Code/Code";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";

export interface ProseProps {
  /** The server says it, and not the page: it is in English. */
  fromServer?: boolean | undefined;
  /** Less seen than what it explains. */
  muted?: boolean | undefined;
  /** An empty line begins another paragraph, and what is between backticks is a Code. No other mark means anything. */
  children: string;
}

/** A text of several paragraphs as the server writes them: the description of a setting. */
export function Prose({ fromServer, muted, children }: ProseProps) {
  return (
    <Stack gap="small">
      {Array.from(children.matchAll(/\S.*?(?=\n\s*\n|\s*$)/gs), ({ 0: paragraph, index }) => (
        <Text key={index} fromServer={fromServer} muted={muted}>
          {Array.from(
            paragraph.matchAll(/`([^`]+)`|[^`]+|`/g),
            ({ 0: piece, 1: code, index: at }) =>
              code === undefined ? piece : <Code key={at}>{code}</Code>,
          )}
        </Text>
      ))}
    </Stack>
  );
}

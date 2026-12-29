import type { KmipItem } from "#lib/kmip";
import { useFormats } from "#i18n";
import { Badge, Identifier, Inline, KeyValueList, Moment, Name, Secret, Text } from "#ui";

import { useTexts } from "./texts";

export interface AttributeValueProps {
  item: KmipItem;
  /** The tags whose value is not drawn. */
  secrets: ReadonlySet<string>;
}

/** The value of an attribute, each kind as it is read. What KMIP writes with a name is said by that name. */
export function AttributeValue({ item: { tag, type, value }, secrets }: AttributeValueProps) {
  const t = useTexts();
  const { exact } = useFormats();
  if (secrets.has(tag)) return <Secret set />;
  if (Array.isArray(value))
    return (
      <KeyValueList
        items={value.map((inside, at) => ({
          key: String(at),
          label: inside.tag,
          value: <AttributeValue item={inside} secrets={secrets} />,
        }))}
      />
    );
  if (typeof value === "boolean") return <Text inline>{value ? t.yes : t.no}</Text>;
  if (type === "DateTime") return <Moment at={String(value)} />;
  if (type === "Interval") return <Text inline>{exact(Number(value), "duration")}</Text>;
  // An Integer that comes as a text is a mask: the names of its bits.
  if (type === "Integer" && typeof value === "string")
    return (
      <Inline gap="tiny">
        {value.split("|").map((bit) => (
          <Badge key={bit} label={bit} />
        ))}
      </Inline>
    );
  if (type !== undefined && readByLetters.has(type))
    return <Identifier>{String(value)}</Identifier>;
  return <Name whole>{String(value)}</Name>;
}

/** What is copied and compared, and not read. */
const readByLetters = new Set([
  "BigInteger",
  "ByteString",
  "Identifier",
  "NameReference",
  "Reference",
]);

import type { ReactNode } from "react";

import type { ConsolePath } from "#lib/path";
import { type Schemas, useDescribeKmip, useKmip, useMay } from "#api";
import { Alert, Breadcrumbs, Code, DataView, EmptyState, Link, PageHeader, Prose, Text } from "#ui";

import { useTexts } from "./texts";

export type Kmip = Schemas["Kmip"];
export type Description = Schemas["KmipDescription"];
export type Version = Schemas["KmipVersion"];

interface KmipPageProps {
  title: string;
  description: string;
  /** What this page is inside of, after the first one of KMIP, which has none. */
  inside?: readonly { label: string; to: ConsolePath }[] | undefined;
  /** What this page asks for. A client that may not is told so, and is offered nothing. */
  operation?: string | undefined;
  /** Draws the page, given what who is signed in may ask for. */
  children: (kmip: Kmip) => ReactNode;
}

/** What is around each page of KMIP: its title, and what is said when KMIP is off or the client may not ask for it. */
export function KmipPage({ title, description, inside, operation, children }: KmipPageProps) {
  const t = useTexts();
  const may = useMay("kmip");
  return (
    <>
      {inside !== undefined && (
        <Breadcrumbs items={[{ label: t.title, to: "/kmip" }, ...inside]} here={title} />
      )}
      <PageHeader title={title} description={description} />
      {may ? <Allowed operation={operation}>{children}</Allowed> : <Off />}
    </>
  );
}

function Off() {
  const t = useTexts();
  return (
    <Alert
      tone="info"
      title={t.off.title}
      actions={<Link to="/configuration?setting=console.kmip">{t.off.configuration}</Link>}
    >
      <Prose>{t.off.why}</Prose>
    </Alert>
  );
}

function Allowed({ operation, children }: Pick<KmipPageProps, "operation" | "children">) {
  const t = useTexts();
  const kmip = useKmip();
  // The session said that it was on, and the configuration was read again since.
  if (kmip.error?.code === "kmip_off") return <Off />;
  return (
    <DataView
      answer={kmip}
      what={t.what.kmip}
      empty={{ when: ({ operations }) => operations.length === 0, ...t.nothing }}
    >
      {(it) =>
        operation === undefined || it.operations.includes(operation) ? (
          children(it)
        ) : (
          <Alert tone="info" title={t.notYours.title(operation, it.client)}>
            <Prose>{t.notYours.why}</Prose>
          </Alert>
        )
      }
    </DataView>
  );
}

interface DescribedProps {
  version?: Version;
  /** Draws what is made from the description. */
  children: (description: Description) => ReactNode;
}

/** The description of KMIP, or that the server gives none of that version. Nothing is guessed of what it does not say. */
export function Described({ version = "3.0", children }: DescribedProps) {
  const t = useTexts();
  const description = useDescribeKmip(version);
  return (
    <DataView
      answer={description}
      what={t.what.description}
      empty={{
        when: ({ version: described, operations }) =>
          described !== version || operations.length === 0,
        title: t.notDescribed.title(version),
        description: t.notDescribed.description,
      }}
    >
      {children}
    </DataView>
  );
}

/** Whose what is made will be. */
export function Owner({ kmip }: { kmip: Kmip }) {
  const t = useTexts();
  return <Text muted>{t.owner(kmip.client)}</Text>;
}

/** The name that KMIP gives to something, beside the word of the page. */
export const Tag = ({ name }: { name: string }) => <Code>{name}</Code>;

/** What is said when an address has something that is not here, with the way to all there is. */
export function NoSuch({ title, description }: { title: string; description: string }) {
  const t = useTexts();
  return (
    <EmptyState
      title={title}
      description={description}
      actions={<Link to="/kmip/operations">{t.operations.title}</Link>}
    />
  );
}

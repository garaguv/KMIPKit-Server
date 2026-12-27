import { useLocation } from "react-router";

import { Code, EmptyState, Link, PageHeader, Text } from "#ui";

import { useTexts } from "./texts";

/** For a path that is of no screen. */
export function NotFound() {
  const t = useTexts();
  const { pathname } = useLocation();
  return (
    <>
      <PageHeader title={t.notFound.title} />
      <EmptyState
        title={t.notFound.nothing}
        description={t.notFound.description}
        actions={<Link to="/">{t.notFound.back}</Link>}
      />
      <Text muted>
        {t.notFound.address} <Code>{pathname}</Code>
      </Text>
    </>
  );
}

import { useLocation } from "react-router";

import { Code, EmptyState, Link, PageHeader, Text } from "#ui";

/** For a path that is of no screen. */
export function NotFound() {
  const { pathname } = useLocation();
  return (
    <>
      <PageHeader title="Not found" />
      <EmptyState
        title="There is no screen here"
        description="The address may be of another version of the console, or have a letter wrong."
        actions={<Link to="/">Go to the overview</Link>}
      />
      <Text muted>
        The address is <Code>{pathname}</Code>
      </Text>
    </>
  );
}

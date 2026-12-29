import { expect, test } from "vitest";

import { render, screen } from "#test";

import { TenantName } from "./TenantName";

test("it says the tenant, and nothing where there is one alone", () => {
  const { rerender } = render(<TenantName>acme</TenantName>);
  expect(screen.getByText("Tenant: acme")).toBeInTheDocument();
  rerender(<TenantName>{undefined}</TenantName>);
  expect(screen.queryByText(/Tenant/)).toBeNull();
});

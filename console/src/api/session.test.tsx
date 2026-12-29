import { QueryClientProvider } from "@tanstack/react-query";
import { expect, test, vi } from "vitest";

import { act, render, renderAlone, screen, serve, session, waitFor } from "#test";

import { ApiError } from "./request";
import { newQueryClient } from "./queries";
import { useSession, useSessionState, useSignIn, useTenants } from "./session";

const secret = "correct horse battery staple";

function draw() {
  const client = newQueryClient();
  let signIn: ReturnType<typeof useSignIn> | undefined;
  function Sample() {
    useSessionState();
    const hook = useSignIn();
    signIn = hook;
    return null;
  }
  renderAlone(
    <QueryClientProvider client={client}>
      <Sample />
    </QueryClientProvider>,
  );
  return { client, signIn: (user: string) => act(() => signIn?.(user, secret)) };
}

/** Everything that TanStack Query keeps, as a text. */
function kept(client: ReturnType<typeof newQueryClient>) {
  const all = [
    ...client
      .getQueryCache()
      .getAll()
      .map(({ queryKey, state }) => ({ queryKey, state })),
    ...client
      .getMutationCache()
      .getAll()
      .map(({ state }) => ({ state })),
  ];
  return JSON.stringify(all);
}

test("the password is sent once and is in no cache, whether it was right or wrong", async () => {
  const store = vi.spyOn(Storage.prototype, "setItem");
  let right = false;
  const asked = serve({
    "GET /api/v1/session": { status: 401, code: "not_signed_in", product: { name: "Example KMS" } },
    "POST /api/v1/session": () =>
      right ? { json: session } : { status: 401, code: "wrong_user_or_password" },
  });
  const { client, signIn } = draw();
  await waitFor(() => {
    expect(kept(client)).toContain("Example KMS");
  });
  await expect(signIn("ana")).rejects.toBeInstanceOf(ApiError);
  expect(kept(client)).not.toContain(secret);
  right = true;
  await signIn("ana");
  expect(kept(client)).toContain('"signedIn":true');
  expect(kept(client)).not.toContain(secret);
  expect(asked.filter(({ method }) => method === "POST").map(({ body }) => body)).toEqual([
    { user: "ana", password: secret },
    { user: "ana", password: secret },
  ]);
  expect(store).not.toHaveBeenCalled();
});

test("a component that is not behind the gate says so", () => {
  function Sample() {
    return useSession().user.name;
  }
  expect(() => renderAlone(<Sample />)).toThrow("not behind the gate");
});

test("the tenants are those of the session before anything is asked, and none is named if there is one", () => {
  function Sample() {
    const { all, of } = useTenants();
    return `all: ${all.join(" ")}; of: ${of("default") ?? "nothing"}`;
  }
  const { unmount } = render(<Sample />, { as: { tenants: ["default", "zeta", "acme"] } });
  expect(screen.getByText("all: default acme zeta; of: default")).toBeInTheDocument();
  unmount();
  render(<Sample />);
  expect(screen.getByText("all: ; of: nothing")).toBeInTheDocument();
});

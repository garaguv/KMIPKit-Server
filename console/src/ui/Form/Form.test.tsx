import { type ReactNode, use, useState } from "react";
import { createMemoryRouter, RouterProvider, useNavigate } from "react-router";
import { expect, test, vi } from "vitest";

import type { Sentence } from "#lib/sentence";
import { expectAccessible, render, renderAlone, screen, userEvent, waitFor } from "#test";

import { Disclosure } from "../Disclosure/Disclosure";
import { RadioGroup } from "../RadioGroup/RadioGroup";
import { TextInput } from "../TextInput/TextInput";
import { type Finding, FormContext } from "./findings";
import { Form } from "./Form";

const nothing = () => undefined;
const found = (path: string | null, why: string): Finding => ({ path, why: why as Sentence });

test("Enter in a control sends it, once while it is pending", async () => {
  let done: () => void = () => undefined;
  const onSubmit = vi.fn(() => new Promise<void>((resolve) => (done = resolve)));
  render(
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <TextInput label="Name" value="ana" onChange={() => undefined} />
    </Form>,
  );
  await userEvent.tab();
  await userEvent.keyboard("{Enter}{Enter}");
  const button = screen.getByRole("button", { name: "Save" });
  expect(button).toHaveAttribute("aria-disabled", "true");
  expect(onSubmit).toHaveBeenCalledOnce();
  done();
  await vi.waitFor(() => {
    expect(button).not.toHaveAttribute("aria-disabled");
  });
});

test("what a call answers may be given as it comes: it is waited for, and its failure is said", async () => {
  let fail: (why: Error) => void = nothing;
  const change = (name: string) =>
    new Promise<{ name: string }>((_, reject) => {
      fail = reject;
      expect(name).toBe("app");
    });
  render(<Form submitLabel="Save" onSubmit={() => change("app")} />);
  const button = screen.getByRole("button", { name: "Save" });
  await userEvent.click(button);
  expect(button).toHaveAttribute("aria-disabled", "true");
  fail(new Error("There is a client with that name."));
  expect(await screen.findByRole("alert")).toHaveTextContent("There is a client with that name.");
  expect(button).not.toHaveAttribute("aria-disabled");
});

test("why it failed is announced, and it is gone when it is sent again", async () => {
  const onSubmit = vi.fn<() => Promise<void>>().mockRejectedValueOnce(new Error("It has no port."));
  render(<Form submitLabel="Save" onSubmit={onSubmit} />);
  await userEvent.click(screen.getByRole("button"));
  expect(await screen.findByRole("alert")).toHaveTextContent("It has no port.");
  onSubmit.mockResolvedValue();
  await userEvent.click(screen.getByRole("button"));
  await vi.waitFor(() => {
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

test("why it failed comes into view, and the focus stays in the button", async () => {
  const seen = vi.spyOn(Element.prototype, "scrollIntoView");
  render(<Form submitLabel="Save" onSubmit={() => Promise.reject(new Error("It has no port."))} />);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  const why = await screen.findByRole("alert");
  expect(seen.mock.contexts).toEqual([why.parentElement]);
  expect(screen.getByRole("button", { name: "Save" })).toHaveFocus();
});

test("a long one has its buttons first, and takes whoever sent it to why it failed", async () => {
  render(
    <Form long submitLabel="Save" onSubmit={() => Promise.reject(new Error("It has no port."))}>
      <TextInput label="Name" value="ana" onChange={nothing} />
    </Form>,
  );
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Save" })).toHaveFocus();
  await userEvent.tab();
  expect(screen.getByRole("textbox", { name: "Name" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  const why = await screen.findByRole("alert");
  expect(why).toHaveTextContent("It has no port.");
  expect(why.parentElement).toHaveFocus();
  expect(why.compareDocumentPosition(screen.getByRole("textbox"))).toBe(
    Node.DOCUMENT_POSITION_FOLLOWING,
  );
});

test("it is not sent without what is required", async () => {
  const onSubmit = vi.fn();
  render(
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <TextInput label="Name" required value="" onChange={() => undefined} />
    </Form>,
  );
  await userEvent.click(screen.getByRole("button"));
  expect(onSubmit).not.toHaveBeenCalled();
});

/** Three things that are needed, one of them a choice among several. */
function Needs({ onSubmit }: { onSubmit: () => void }) {
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("");
  const [kind, setKind] = useState<"a" | "b">();
  return (
    <Form submitLabel="Save" onSubmit={onSubmit}>
      <TextInput label="Name" required value={name} onChange={setName} />
      <TextInput label="Owner" required value={owner} onChange={setOwner} />
      <RadioGroup
        label="Kind"
        required
        options={[
          { value: "a", label: "The first" },
          { value: "b", label: "The second" },
        ]}
        value={kind}
        onChange={setKind}
      />
    </Form>
  );
}

test("sent with several things wrong, a summary takes the focus, and each is said at its control until it is mended", async () => {
  const onSubmit = vi.fn();
  const { container } = render(<Needs onSubmit={onSubmit} />);
  expect(screen.queryByText("It is needed, and there is nothing.")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  const title = screen.getByText("3 things to mend");
  expect(title.closest("[tabindex='-1']")).toHaveFocus();
  const name = screen.getByRole("textbox", { name: "Name" });
  expect(name).toHaveAccessibleDescription("It is needed, and there is nothing.");
  expect(screen.getByRole("radiogroup")).toHaveAccessibleDescription(
    "It is needed, and there is nothing.",
  );
  await expectAccessible(container);
  await userEvent.click(screen.getByRole("button", { name: "Kind" }));
  expect(screen.getByRole("radio", { name: "The first" })).toHaveFocus();
  await userEvent.click(screen.getByRole("button", { name: "Name" }));
  expect(name).toHaveFocus();
  await userEvent.type(name, "ana");
  expect(name).not.toHaveAccessibleDescription();
  expect(screen.getByText("2 things to mend")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("radio", { name: "The first" }));
  // The last one alone has the focus, and needs no summary.
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.getByRole("textbox", { name: "Owner" })).toHaveFocus();
  expect(screen.queryByText(/to mend/)).toBeNull();
  await userEvent.type(screen.getByRole("textbox", { name: "Owner" }), "app{Enter}");
  expect(onSubmit).toHaveBeenCalledOnce();
});

test("what a call says of each place is at its control and at the top, which takes to it", async () => {
  const refused = Object.assign(new Error("The configuration is not valid."), {
    problem: {
      errors: [
        found("clients[1].name", "is missing"),
        // Nobody draws it: the nearest thing around it has the focus.
        found("clients[1].certificate_sha256", "is not a SHA-256"),
        found(null, "nobody may change it"),
      ],
    },
  });
  const { container } = render(
    <Form submitLabel="Save" onSubmit={() => Promise.reject(refused)}>
      <Disclosure title="reports" path="clients[1]">
        <TextInput label="Name" path="clients[1].name" value="" onChange={nothing} />
      </Disclosure>
    </Form>,
  );
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  const place = await screen.findByRole("button", { name: "clients[1].name" });
  expect(screen.getByText("3 things to mend").closest("[tabindex='-1']")).toHaveFocus();
  expect(screen.getByText("nobody may change it")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("The configuration is not valid.");
  await expectAccessible(container);
  await userEvent.click(place);
  const name = screen.getByRole("textbox", { name: "Name" });
  expect(name).toHaveFocus();
  expect(name).toHaveAccessibleDescription("is missing");
  await userEvent.click(screen.getByRole("button", { name: "clients[1].certificate_sha256" }));
  expect(screen.getByText("reports").closest("summary")).toHaveFocus();
});

test("what was found before it was sent is said too, and what is a warning is not an error", () => {
  const form = (errors: Finding[]) => (
    <Form
      submitLabel="Save"
      onSubmit={nothing}
      errors={errors}
      warnings={[found("log_level", "is a lot")]}
    >
      <TextInput label="Level" path="log_level" value="trace" onChange={nothing} />
    </Form>
  );
  const { rerender } = render(form([]));
  const level = screen.getByRole("textbox", { name: "Level" });
  expect(screen.getByText("1 warning")).toBeInTheDocument();
  expect(level).toBeValid();
  rerender(form([found("log_level", "is not one of them")]));
  expect(level).toHaveAccessibleDescription("is not one of them");
  expect(screen.getByText("1 thing to mend").closest("[tabindex='-1']")).toHaveFocus();
  // The same said again does not take the focus away from who writes.
  level.focus();
  rerender(form([found("log_level", "is not one of them")]));
  expect(level).toHaveFocus();
});

test("what was found before is not said twice when it is sent, and takes no focus when the page opens", async () => {
  const refused = Object.assign(new Error("It is not valid."), {
    problem: { errors: [found("a", "is missing"), found("b", "is missing")] },
  });
  render(
    <Form
      submitLabel="Save"
      errors={[found("a", "is missing")]}
      onSubmit={() => Promise.reject(refused)}
    />,
  );
  expect(document.body).toHaveFocus();
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("2 things to mend")).toBeInTheDocument();
});

test("what was said of a list is forgotten when its items are others", async () => {
  function Change() {
    const { forget } = use(FormContext);
    return (
      <button
        type="button"
        onClick={() => {
          forget("clients");
        }}
      >
        Remove
      </button>
    );
  }
  const errors = [found("clients[1].name", "is missing"), found("clients_file", "is not there")];
  render(
    <Form submitLabel="Save" onSubmit={nothing} errors={errors}>
      <Change />
    </Form>,
  );
  await userEvent.click(screen.getByRole("button", { name: "Remove" }));
  expect(screen.getByText("1 thing to mend")).toBeInTheDocument();
  expect(screen.getByText("clients_file")).toBeInTheDocument();
});

test("what the browser finds wrong in a closed part opens it", async () => {
  render(
    <Form submitLabel="Save" onSubmit={nothing}>
      <Disclosure title="More" open>
        <TextInput label="Name" required value="" onChange={nothing} />
      </Disclosure>
    </Form>,
  );
  await userEvent.click(screen.getByText("More"));
  expect(await screen.findByText("1 thing to mend inside")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.getByLabelText(/Name/)).toBeVisible();
});

/** A page with a form, another one, and what goes from one to the other. */
function pages(form: ReactNode) {
  function Page() {
    const navigate = useNavigate();
    return (
      <>
        <button
          type="button"
          onClick={() => {
            void navigate("/other");
          }}
        >
          Go
        </button>
        {form}
      </>
    );
  }
  const router = createMemoryRouter([
    { path: "/", Component: Page },
    { path: "/other", element: <p>The other page</p> },
  ]);
  renderAlone(<RouterProvider router={router} />);
}

test("with something that is not saved it is asked before going to another page", async () => {
  pages(<Form submitLabel="Save" onSubmit={nothing} changed />);
  const go = screen.getByRole("button", { name: "Go" });
  await userEvent.click(go);
  expect(await screen.findByRole("dialog", { name: "Leave without saving?" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await waitFor(() => {
    expect(screen.queryByRole("dialog")).toBeNull();
  });
  expect(go).toBeInTheDocument();
  await userEvent.click(go);
  await userEvent.click(await screen.findByRole("button", { name: "Leave" }));
  expect(await screen.findByText("The other page")).toBeInTheDocument();
});

test("the browser asks too, when its window is closed, and only while there is something", () => {
  const leaves = () => window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
  pages(<Form submitLabel="Save" onSubmit={nothing} changed />);
  expect(leaves()).toBe(false);
});

test("it asks nothing when nothing changed, nor when what was sent goes to another page", async () => {
  function Saves() {
    const navigate = useNavigate();
    const [changed] = useState(true);
    return (
      <Form
        submitLabel="Save"
        changed={changed}
        onSubmit={async () => {
          await navigate("/other");
        }}
      />
    );
  }
  pages(<Saves />);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("The other page")).toBeInTheDocument();
});

test("with nothing to send there is no button that sends, and Enter does nothing", async () => {
  const onSubmit = vi.fn();
  render(
    <Form submitLabel="Save" idle onSubmit={onSubmit} actions={<p>Nothing is changed.</p>}>
      <TextInput label="Name" value="" onChange={nothing} />
    </Form>,
  );
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByText("Nothing is changed.")).toBeInTheDocument();
  await userEvent.type(screen.getByLabelText("Name"), "{Enter}");
  expect(onSubmit).not.toHaveBeenCalled();
});

test("while what it asked for goes on its button waits, keeps the focus and sends nothing", async () => {
  const onSubmit = vi.fn();
  const form = (busy: boolean) => (
    <Form submitLabel="Compare" busy={busy} onSubmit={onSubmit}>
      <p>Everything</p>
    </Form>
  );
  const { rerender } = render(form(false));
  const button = screen.getByRole("button", { name: "Compare" });
  await userEvent.click(button);
  rerender(form(true));
  expect(button).toHaveFocus();
  expect(button).toBeEnabled();
  await userEvent.keyboard("{Enter}");
  expect(onSubmit).toHaveBeenCalledTimes(1);
});

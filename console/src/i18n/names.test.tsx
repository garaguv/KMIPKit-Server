import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { act, renderAlone, screen } from "#test";

import { language } from "./language";
import { type Named, namedIn, useNamed } from "./names";

const id = "clients[](certificate)";
const named = namedIn({
  ...{ backend: {}, capability: {}, error: {}, node: {}, outcome: {}, reason: {}, run: {} },
  ...{ task: {}, verification: {} },
  journal: { Replace: "Destrucción de una clave que otra ha sustituido" },
  metric: { kmip_requests: "Peticiones atendidas" },
  setting: { [id]: { title: "El certificado", values: { look: "Mirar" } } },
  state: { Destroyed: "Destruido" },
});

test("what has a name is said by its kind and its name", () => {
  expect(named("state", "Destroyed", "Destroyed")).toBe("Destruido");
  expect(named("metric", "kmip_requests", "Requests answered")).toBe("Peticiones atendidas");
  expect(named("journal", "Replace", "Replace")).toMatch(/^Destrucción/);
  expect(named("setting", id, "The certificate", "title")).toBe("El certificado");
  expect(named("setting", id, "To look", { value: "look" })).toBe("Mirar");
});

test("when the page has no text the server speaks", () => {
  expect(named("state", "Archived", "Archived")).toBe("Archived");
  expect(named("state", "constructor", "constructor")).toBe("constructor");
  expect(named("setting", "listen", "Where it listens", "title")).toBe("Where it listens");
  expect(named("setting", id, "By which it is known.", "summary")).toBe("By which it is known.");
  expect(named("setting", id, "To change", { value: "change" })).toBe("To change");
});

test("a component says it in the language of the page", () => {
  function State() {
    return useNamed()("state", "PreActive", "PreActive");
  }
  renderAlone(<State />);
  expect(screen.getByText("Not active yet")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText("Todavía no activo")).toBeInTheDocument();
});

test("a sentence of the server is what is said, and never the name: the types refuse it", () => {
  const sentence = "the catalogue is not available" as Sentence;
  expect(named("error", "new_code", sentence)).toBe(sentence);
  // It does not compile if a Sentence could be the name.
  const refused: Sentence extends Parameters<Named>[1] ? never : true = true;
  expect(refused).toBe(true);
});

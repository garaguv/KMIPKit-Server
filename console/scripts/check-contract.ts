// Reads the contract of the API (api/openapi.yaml), its examples and the pages they name, and says what does
// not fit: the page and the server are built from it, and a mistake in it is a mistake in the two.
import { globSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";

import { Validator } from "@seriousme/openapi-schema-validator";
import { Ajv2020, type ErrorObject } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import type { components } from "../src/api/schema.ts";
import { kmipSecrets } from "../src/lib/kmip.ts";
import {
  api,
  callsOf,
  codesOf,
  type Contract,
  nameOf,
  readContract,
  type Schema,
} from "./contract.ts";
import { kmipDocument, objectOf } from "./kmip-openapi.ts";

type Schemas = components["schemas"];
type Setting = Schemas["Setting"];
type Value = Schemas["ConfigurationValue"];
type Tree = Schemas["ConfigurationTree"];
type Kmip = Schemas["KmipDescription"];
type Item = Schemas["KmipItem"];

type Texts = ReadonlyMap<string, string>;

type Refuse = (what: string) => void;

/**
 * Gives the function that says what is wrong with a document, given its examples by their path and the pages
 * of docs/ by their name. A mistake in the form hides those of the meaning: these are looked for when there is
 * none of the others.
 */
export async function checkerOf(
  document: string,
): Promise<(examples: Texts, pages: Texts) => string[]> {
  const problems: string[] = [];
  const contract = readContract(document);
  const { valid, errors } = await new Validator().validate(structuredClone({ ...contract }));
  if (!valid) problems.push(`it is not OpenAPI 3.1: ${JSON.stringify(errors).slice(0, 2000)}`);
  const { schemas } = contract.components;
  for (const [, name = ""] of document.matchAll(/#\/components\/schemas\/(\w+)/g))
    if (!Object.hasOwn(schemas, name)) problems.push(`there is no schema ${name}`);
  if (problems.length > 0) return () => problems;

  conventions(contract, document, (what) => problems.push(what));
  const misfits = fitter(contract);
  return (examples, pages) => {
    const found = [...problems];
    const refuse: Refuse = (what) => found.push(what);
    const answers = readExamples(examples, refuse);
    examplesFit(contract, misfits, answers, refuse);
    if (found.length === 0) meaning(contract, answers, pages, refuse);
    return found;
  };
}

/** What the schemas cannot say: that the examples agree among themselves, and with the pages. */
function meaning(
  contract: Contract,
  answers: ReadonlyMap<string, unknown>,
  pages: Texts,
  refuse: Refuse,
) {
  const answer = (name: string) => answers.get(`v1/${name}.json`);
  const { settings } = answer("configuration/description.GET") as Schemas["Description"];
  settingsHold(settings, pages, refuse);
  for (const name of ["configuration.GET", "configuration/read-again.POST"]) {
    const { configuration } = answer(name) as Schemas["Configuration"];
    blockFits(configuration, settings, "", configuration, refuse);
  }

  const kmip = answer("kmip/description.GET") as Kmip;
  const lacks: string[] = [];
  kmipHolds(kmip, (what) => lacks.push(what));
  lacks.forEach(refuse);
  const { attributes } = answer("objects/_id.GET") as Schemas["ObjectDetail"];
  for (const item of attributes) attributeFits(item, kmip, "objects/_id", refuse);
  noSecret(attributes, kmipSecrets(kmip), refuse);
  if (lacks.length === 0) kmipAnswers(contract, answers, kmip, refuse);
}

/** What the head of the document says of every call and of every text, and OpenAPI does not know. */
function conventions(contract: Contract, document: string, refuse: Refuse) {
  const ids = new Set<string>();
  for (const { id, call } of callsOf(contract)) {
    if (ids.has(id)) refuse(`${id}: two calls have that name`);
    ids.add(id);
    if (!/^[a-z]+(?:[A-Z][a-z]*)*$/.test(id)) refuse(`${id}: it is not in camelCase`);
    if (![1, 2, 3].includes(call["x-stage"] as number)) refuse(`${id}: it has no x-stage`);
    if (!["look", "change", "kmip"].includes(call["x-permission"] as string))
      refuse(`${id}: it has no x-permission`);
    for (const flag of ["x-audit", "x-prolongs-the-session"])
      if (typeof call[flag] !== "boolean") refuse(`${id}: it has no ${flag}`);
    // One that the server answers lacks nothing: its tests hold which are.
    if (!["string", "undefined"].includes(typeof call["x-needs"]))
      refuse(`${id}: its x-needs is not a text`);
    if (call.responses.default === undefined) refuse(`${id}: it has no answer by default`);
  }

  const { schemas } = contract.components;
  const listed = schemas.Problem?.properties?.code?.enum ?? [];
  const table = [...codesOf(contract).keys()];
  if (JSON.stringify(table.toSorted()) !== JSON.stringify(listed.toSorted()))
    refuse(
      `the table of the codes and the list of Problem differ: ${table.join()} / ${listed.join()}`,
    );
  for (const name of Object.keys(schemas))
    if (!document.includes(`#/components/schemas/${name}"`))
      refuse(`nothing uses the schema ${name}`);
  sentences("", schemas, refuse);
}

/** The fields that carry a text for a person. One that is not a `Sentence` would be translated by guess. */
const said = new Set(
  "why text help detail warning without failing failed last_error not_writable built_on notices lines summary".split(
    " ",
  ),
);
const isSentence = ({ $ref, oneOf, items }: Schema): boolean =>
  ($ref !== undefined && nameOf($ref) === "Sentence") ||
  (oneOf?.some(isSentence) ?? false) ||
  (items !== undefined && isSentence(items));

function sentences(at: string, node: unknown, refuse: Refuse) {
  if (node === null || typeof node !== "object") return;
  for (const [name, field] of Object.entries((node as Schema).properties ?? {}))
    // `lines` is how many, in the check of the chain.
    if (said.has(name) && field.type !== "integer" && !isSentence(field))
      refuse(`${at}.${name}: it is a sentence, and does not say so`);
  for (const [key, one] of Object.entries(node)) sentences(`${at}/${key}`, one, refuse);
}

function readExamples(texts: Texts, refuse: Refuse) {
  const answers = new Map<string, unknown>();
  for (const [name, text] of texts) {
    try {
      answers.set(name, JSON.parse(text));
    } catch (error) {
      refuse(`${name}: ${String(error)}`);
    }
  }
  return answers;
}

/**
 * A schema that takes no field but its own: with one that takes others, a field with its name misspelt would
 * pass. What `allOf` joins is closed around the whole, so its parts stay open (`Name__open`).
 */
function closed(schema: unknown, part = false): unknown {
  if (Array.isArray(schema)) return schema.map((one) => closed(one));
  if (schema === null || typeof schema !== "object") return schema;
  const whole: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(schema)) {
    if (key === "discriminator") continue;
    if (key === "$ref") whole[key] = `contract${value}${part ? "__open" : ""}`;
    else if (key === "allOf") whole[key] = (value as unknown[]).map((one) => closed(one, true));
    else if (key === "properties")
      whole[key] = Object.fromEntries(
        Object.entries(value as object).map(([name, one]) => [name, closed(one)]),
      );
    else if (["const", "enum", "default", "required"].includes(key)) whole[key] = value;
    else whole[key] = closed(value);
  }
  if (!part && !("additionalProperties" in schema) && ("properties" in schema || "allOf" in schema))
    whole.unevaluatedProperties = false;
  return whole;
}

interface Schemed {
  components: Pick<Contract["components"], "schemas">;
}

/** Gives the function that says what of a value does not fit a schema of the contract, closed, as Ajv says it. */
export function validatorOf({
  components,
}: Schemed): (schema: Schema, value: unknown) => ErrorObject[] {
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  addFormats(ajv);
  ajv.addFormat("password", true);
  ajv.addSchema({
    $id: "contract",
    components: {
      schemas: Object.fromEntries(
        Object.entries(components.schemas).flatMap(([name, schema]) => [
          [name, closed(schema)],
          [`${name}__open`, closed(schema, true)],
        ]),
      ),
    },
  });
  return (schema, value) => {
    const fits = ajv.compile(closed(schema) as object);
    return fits(value) ? [] : (fits.errors ?? []);
  };
}

/** The same, each in a line. */
export function fitter(contract: Schemed): (schema: Schema, value: unknown) => string[] {
  const errorsOf = validatorOf(contract);
  return (schema, value) =>
    errorsOf(schema, value)
      .slice(0, 6)
      .map((it) => `${it.instancePath || "/"} ${it.message} ${JSON.stringify(it.params)}`);
}

/** Each call has its example and each example its call, and it fits. */
function examplesFit(
  contract: Contract,
  misfits: ReturnType<typeof fitter>,
  answers: ReadonlyMap<string, unknown>,
  refuse: Refuse,
) {
  const schema = (name: string): Schema => ({ $ref: `#/components/schemas/${name}` });
  const left = new Set(answers.keys());
  const look = (name: string, as: Schema) => {
    left.delete(name);
    for (const what of misfits(as, answers.get(name))) refuse(`${name}: ${what}`);
  };
  for (const { id, method, path, schema: as } of callsOf(contract)) {
    if (as === undefined) continue;
    const name = `v1${path.replaceAll(/\{(\w+)\}/g, "_$1")}.${method}.json`;
    if (answers.has(name)) look(name, as);
    else refuse(`${id}: there is no ${name}`);
  }
  for (const [name, answer] of answers) {
    if (name.startsWith("problems/")) {
      const { code } = answer as Schemas["Problem"];
      if (name !== `problems/${code}.json`) refuse(`${name}: its code is ${code}`);
      look(name, schema(code === "not_signed_in" ? "SignedOut" : "Problem"));
    }
    if (name.startsWith("kmip/"))
      look(name, schema(name.startsWith("kmip/refused") ? "Problem" : "KmipValues"));
  }
  for (const name of left) refuse(`${name}: it is of no call`);
  for (const [code, statuses] of codesOf(contract)) {
    const name = `problems/${code}.json`;
    const problem = answers.get(name) as Schemas["Problem"] | undefined;
    if (problem === undefined) refuse(`${code}: there is no ${name}`);
    else if (!statuses.includes(problem.status))
      refuse(
        `${name}: its status is ${problem.status}, and that of the table is ${statuses.join()}`,
      );
  }
}

/** The settings inside of one. */
const inside = (setting: Setting): Setting[] => {
  switch (setting.kind) {
    case "block":
      return setting.settings;
    case "list":
      return [setting.items];
    case "one_of":
      return setting.options;
    case "cases":
      return setting.cases.map((it) => it.setting);
    default:
      return [];
  }
};

const all = (settings: Setting[]): Setting[] =>
  settings.flatMap((setting) => [setting, ...all(inside(setting))]);

/** The names that GitHub gives to the headings of a page. */
const headings = (page: string) =>
  Array.from(page.matchAll(/^#+ (.*)$/gm), ([, title = ""]) =>
    title
      .toLowerCase()
      .replaceAll(/[^\w\- ]/g, "")
      .replaceAll(" ", "-"),
  );

/** Each setting has a name of its own, a page that explains it and what happens without it, and needs what there is. */
function settingsHold(settings: Setting[], pages: Texts, refuse: Refuse) {
  const every = all(settings);
  const places = new Set(every.map(({ path }) => path));
  const ids = new Set<string>();
  for (const setting of every) {
    const { id, key, path, summary, required, page, needs = [] } = setting;
    if (ids.has(id)) refuse(`${id}: two settings have that id`);
    ids.add(id);
    for (const other of needs)
      if (!places.has(other)) refuse(`${id}: it needs ${other}, which is not a setting`);
    if (summary.length > 130 || summary.includes("\n"))
      refuse(`${id}: its summary is more than a line`);

    const [name = "", anchor] = page.split("#");
    const text = pages.get(basename(name));
    // shortcut: the page has no section for the console, until the door of decision 0100 brings it. Then, for all.
    if (!path.startsWith("console") && !path.endsWith(".console")) {
      if (text === undefined || (anchor !== undefined && !headings(text).includes(anchor)))
        refuse(`${id}: there is no ${page}`);
    }

    const saysIt =
      required ||
      key === null ||
      "default" in setting ||
      setting.without !== undefined ||
      (setting.kind === "block" && !setting.turns_on) ||
      // The ways to enrol a certificate: one of them has to be there, and their `one_of` says it.
      /certificate|issuer/.test(path);
    if (!saysIt) refuse(`${id}: nobody says what happens without it`);
    if ("default" in setting) valueFits(setting.default as Value, setting, path, {}, refuse);
  }
}

const isTree = (value: unknown): value is Tree =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Whether a value of the configuration is what its setting says, and a secret is not in sight. */
function valueFits(value: Value, setting: Setting, at: string, whole: Tree, refuse: Refuse): void {
  const no = (what: string) => {
    refuse(`${at}: ${what}`);
  };
  const secret = isTree(value) && value.secret === "set" && value.from === at;
  if (setting.kind === "secret" || setting.kind === "free") {
    if (!secret) no("it is a secret, and it is shown");
    return;
  }
  if (secret) {
    no("it is no secret, and it is hidden");
    return;
  }
  switch (setting.kind) {
    case "cases": {
      const written = (path: string) =>
        path
          .split(".")
          .reduce<unknown>((there, key) => (isTree(there) ? there[key] : undefined), whole);
      const found = setting.cases.find(({ when }) =>
        when.every((it) =>
          it.is === undefined
            ? (written(it.path) !== undefined) === it.written
            : written(it.path) === it.is,
        ),
      );
      if (found === undefined) no("it is of no case");
      else valueFits(value, found.setting, at, whole, refuse);
      return;
    }
    case "block":
      if (isTree(value)) blockFits(value, setting.settings, at, whole, refuse);
      else no("it is not a block");
      return;
    case "list": {
      if (!Array.isArray(value)) {
        no("it is not a list");
        return;
      }
      const { items, minimum_items: least, named_by: name } = setting;
      if (value.length < least) no("it has too few");
      if (name !== undefined) {
        const names = value.map((one) => (isTree(one) ? one[name] : undefined));
        if (new Set(names).size !== names.length) no(`two have one ${name}`);
      }
      for (const [index, one] of value.entries())
        valueFits(one, items, `${at}[${index}]`, whole, refuse);
      return;
    }
    case "boolean":
      if (typeof value !== "boolean") no("it is not true or false");
      return;
    case "integer":
    case "duration":
    case "size":
      if (typeof value !== "number" || !Number.isSafeInteger(value)) no("it is not a whole number");
      else if (value < setting.minimum || value > (setting.maximum ?? Infinity))
        no("it is out of its range");
      return;
    default:
      if (typeof value !== "string") {
        no("it is not a text");
        return;
      }
  }
  if (setting.kind === "choice" && !setting.choices.some((it) => it.value === value))
    no("it is not one of its choices");
  if (setting.kind === "fingerprint" && !/^(?:[\dA-Fa-f]{2}:?){32}$/.test(value))
    no("it is not a SHA-256");
  if (
    setting.kind === "text" &&
    setting.pattern !== undefined &&
    !new RegExp(setting.pattern, "u").test(value)
  )
    no(`it does not fit ${setting.pattern}`);
}

function blockFits(block: Tree, settings: Setting[], at: string, whole: Tree, refuse: Refuse) {
  const left = new Set(Object.keys(block));
  for (const setting of settings) {
    const options = setting.kind === "one_of" ? setting.options : [setting];
    const written = options.filter(({ key }) => key !== null && left.delete(key));
    if (setting.required && written.length === 0) refuse(`${at || "/"}: it lacks ${setting.id}`);
    if (written.length > 1) refuse(`${at}: it has more than one of ${setting.id}`);
    for (const one of written) {
      const value = block[one.key ?? ""];
      if (value !== undefined)
        valueFits(value, one, at === "" ? (one.key ?? "") : `${at}.${one.key}`, whole, refuse);
    }
  }
  for (const key of left) refuse(`${at || "/"}: ${key} is not a setting`);
}

/** The description of KMIP names nothing that it lacks, and has nothing that is of nothing. */
function kmipHolds(kmip: Kmip, refuse: Refuse) {
  const special: Record<string, string[]> = {
    Structure: ["@attributes", "@attribute", "@object"],
    Enumeration: ["@attribute"],
  };
  const tables: Record<string, object> = {
    Structure: kmip.structures,
    Enumeration: kmip.enumerations,
    Integer: kmip.masks,
  };
  const used = new Set(kmip.objects.map(({ structure }) => structure));
  const fields = [
    ...Object.entries(kmip.structures),
    ...kmip.operations.map((it) => [it.name, [...it.request, ...it.response]] as const),
    ["attributes", kmip.attributes] as const,
  ];
  for (const [name, list] of fields)
    for (const { tag, values } of list)
      for (const { type, of } of values) {
        if (type === "Structure" && of !== null) used.add(of);
        const known =
          of === null
            ? type !== "Structure"
            : (special[type]?.includes(of) ?? false) || Object.hasOwn(tables[type] ?? {}, of);
        if (!known) refuse(`${name}.${tag}: nothing says what the ${type} ${of} is`);
      }
  for (const { tag, structure } of kmip.objects)
    if (!Object.hasOwn(kmip.structures, structure)) refuse(`${tag}: it has no structure`);
  for (const name of Object.keys(kmip.structures))
    if (!used.has(name)) refuse(`${name}: nothing uses that structure`);
}

type Values = Schemas["KmipValue"][];

/** Whether an item of KMIP can be read with the description. */
function itemFits(item: Item, values: Values, kmip: Kmip, at: string, refuse: Refuse) {
  const type = item.type ?? "Structure";
  const form = values.find((it) => it.type === type);
  if (form === undefined) {
    refuse(`${at}: it is a ${type}, and may be ${values.map((it) => it.type).join()}`);
    return;
  }
  if (Array.isArray(item.value)) {
    if (form.of === "@attributes")
      for (const one of item.value) attributeFits(one, kmip, at, refuse);
    else fieldsFit(item.value, kmip.structures[form.of ?? ""] ?? [], kmip, at, refuse);
    return;
  }
  const names = { Enumeration: kmip.enumerations, Integer: kmip.masks }[type]?.[form.of ?? ""];
  if (names === undefined || typeof item.value !== "string") return;
  for (const name of item.value.split("|"))
    if (!names.includes(name)) refuse(`${at}: ${name} is not of ${form.of}`);
}

function fieldsFit(
  items: Item[],
  fields: Schemas["KmipField"][],
  kmip: Kmip,
  at: string,
  refuse: Refuse,
) {
  for (const { tag, required } of fields)
    if (required && tag !== null && !items.some((it) => it.tag === tag))
      refuse(`${at}: it lacks ${tag}`);
  const anyObject = fields.some(({ tag }) => tag === null);
  for (const item of items) {
    const object = anyObject ? kmip.objects.find(({ tag }) => tag === item.tag) : undefined;
    const values =
      object === undefined
        ? fields.find(({ tag }) => tag === item.tag)?.values
        : [{ type: "Structure" as const, of: object.structure }];
    if (values === undefined) refuse(`${at}: ${item.tag} is not one of its fields`);
    else itemFits(item, values, kmip, `${at}.${item.tag}`, refuse);
  }
}

function attributeFits(item: Item, kmip: Kmip, at: string, refuse: Refuse) {
  const attribute = kmip.attributes.find(({ tag }) => tag === item.tag);
  if (attribute === undefined) refuse(`${at}: the server keeps no ${item.tag}`);
  else itemFits(item, attribute.values, kmip, `${at}.${item.tag}`, refuse);
}

/** An object is given without what may be a secret in its attributes, however deep it is. */
function noSecret(items: Item[], secrets: ReadonlySet<string>, refuse: Refuse) {
  for (const { tag, value } of items) {
    if (secrets.has(tag)) refuse(`objects/_id: ${tag} may be a secret`);
    if (Array.isArray(value)) noSecret(value, secrets, refuse);
  }
}

/** The status of what KMIP refuses, by its *Result Reason*: the table of `askKmip`. */
const statusOf = (reason: string) =>
  /^(?:PermissionDenied|AuthenticationNotSuccessful)$/.test(reason)
    ? 403
    : reason.endsWith("NotFound")
      ? 404
      : /^(?:GeneralFailure|CryptographicFailure)$/.test(reason)
        ? 500
        : 422;

/** The example of the call is the answer of a *Create*, and any other has a file with its name. */
export const kmipFile = (operation: string) =>
  operation === "Create" ? "v1/kmip/operations/_operation.POST.json" : `kmip/${operation}.json`;

/** What is offered is described, and has an answer that is of it; and every refusal says why. */
function kmipAnswers(
  contract: Contract,
  answers: ReadonlyMap<string, unknown>,
  kmip: Kmip,
  refuse: Refuse,
) {
  const names = kmip.operations.map(({ name }) => name);
  for (const name of (answers.get("v1/kmip.GET.json") as Schemas["Kmip"]).operations)
    if (!names.includes(name)) refuse(`${name}: it is offered, and nothing describes it`);

  const misfits = fitter(kmipDocument(kmip, contract));
  for (const { name, response } of kmip.operations) {
    const file = kmipFile(name);
    if (!answers.has(file)) refuse(`${name}: it is described, and there is no ${file}`);
    else
      for (const what of misfits(objectOf(kmip, response), answers.get(file)))
        refuse(`${file}: ${what}`);
  }

  for (const [file, answer] of answers) {
    if (/^kmip\/(?!refused)/.test(file) && !names.some((name) => kmipFile(name) === file))
      refuse(`${file}: it is of no operation`);
    const { code, status, reason } = answer as Schemas["Problem"];
    if (file.startsWith("kmip/refused") && code !== "kmip_refused")
      refuse(`${file}: its code is ${code}`);
    if (code !== "kmip_refused") continue;
    if (reason === undefined) refuse(`${file}: it does not say why`);
    else if (status !== statusOf(reason))
      refuse(`${file}: its status is ${status}, and that of ${reason} is ${statusOf(reason)}`);
  }
}

/** The files as they are now. */
export function readTexts() {
  const read = (folder: string, pattern: string): Texts =>
    new Map(
      globSync(pattern, { cwd: folder }).map((name) => [
        name,
        readFileSync(join(folder, name), "utf8"),
      ]),
    );
  return {
    document: readFileSync(join(api, "openapi.yaml"), "utf8"),
    examples: read(join(api, "examples"), "**/*.json"),
    pages: read(join(api, "..", "..", "docs"), "*.md"),
  };
}

if (import.meta.main) {
  const { document, examples, pages } = readTexts();
  const problems = (await checkerOf(document))(examples, pages);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
  } else {
    const calls = callsOf(readContract(document)).length;
    console.log(
      `check:contract: ${calls} calls and ${examples.size} examples, and all of them fit`,
    );
  }
}

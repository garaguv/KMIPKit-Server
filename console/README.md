# The web console

The page of whoever operates the server: a single-page application that the server itself gives, from a
door of its own that is closed unless the configuration opens it. It is in English and in Spanish.

It has the overview of the server, its objects, the operations of KMIP, who gets in, the audit trail, the
journal, the comparison with the backend, the backend, the nodes, the metrics and the configuration. **The
server answers what they look at, and not yet what changes it** ([`docs/console.md`](../docs/console.md)): the screens were
tried with the examples of its contract. Why it is made this way is in
[decision 0102](../docs/decisions/0102-how-the-console-is-built.md).

## Run it

Node 24.15 or later, and nothing else:

```bash
cd console
npm ci
npm run dev        # http://127.0.0.1:5173, with a server that is only examples
```

There is no real server behind it. It answers every call with its example in the contract (`api/examples/`),
and remembers in memory whether you signed in, and for 20 seconds what you asked for and takes long. Any user
and password get in, and three users do not, so that those screens can be seen: `wrong` (401), `slow` (429)
and `down` (503). The user `look` may only look: it sees each screen as who can change nothing.

**A screen has four states, and each is seen by writing it in its address.** The page knows nothing of it: the
browser says to the server of the examples in which address it is. It works with `npm run dev` alone, and ends
when you go to another screen.

| Address                                       | What is seen                                                                                                                            |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `/objects`                                    | The data                                                                                                                                |
| `/objects?mock=none`                          | There is none: lists with nothing, and what nobody has asked for yet                                                                    |
| `/objects?mock=slow`                          | It is coming, for 5 seconds                                                                                                             |
| `/objects?mock=catalogue_unavailable`         | It failed, with any `code` of the contract: `not_found`, `busy`, `internal`…                                                            |
| `/comparison?mock=runComparison:busy`         | The same for one call, by its `operationId`, and the rest as they are. There may be several: `?mock=listNodes:none&mock=getStatus:slow` |
| `/comparison?mock=runComparison:no_such_call` | A server that does not have that call yet                                                                                               |
| `/objects?mock=askKmip:kmip_refused`          | KMIP refuses what it is asked: it gives no secret. Or `askKmip:refused_not_found`, `askKmip:refused_not_allowed`                        |

The example of a configuration has something to mend. With `/configuration?mock=validateConfiguration:none` nothing is
wrong, and what the change would do is seen. The metrics move at each answer, for their lines to be seen.

**Open `/components` first.** It is the gallery: every component, in all its variants and states. It is
how to find what exists before something is written twice. It is only in the development build.

| Command                | What it does                                                                                                                                       |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run dev`          | The page, the gallery and the examples, and it changes as you write                                                                                |
| `npm run build`        | Makes `dist/`, which goes inside the server. It is never committed                                                                                 |
| `npm run preview`      | Gives `dist/` with the examples, **under the same security policy as the server**. What works with `dev` and not here breaks a rule of that policy |
| `npm run check`        | Everything the CI checks, the build too                                                                                                            |
| `npm run format`       | Writes the files as prettier wants them                                                                                                            |
| `npm run api:types`    | Writes `src/api/schema.ts`, the types and the list of the calls, from the contract                                                                 |
| `npm run kmip:openapi` | Writes `api/kmip.openapi.json`, each operation of KMIP with its address and its schemas, from the description in `api/examples/`                   |

## The folders, and what each may do

`npm run lint` fails on any breach. A comment does not turn a rule off: an exception is written in
[`eslint.folders.js`](eslint.folders.js), where it is seen.

| Folder                 | What is in it                                                                    | What it may import                                                       | What only it may do                                              |
| ---------------------- | -------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------------------- |
| `src/ui/`              | The components                                                                   | itself, `#i18n`, `#lib`, react, react-router                             | HTML elements, CSS, `className`, `style`                         |
| `src/api/`             | A function and a hook for each call of the server                                | itself, `#lib`, react                                                    | `fetch`; and TanStack Query, in `queries.ts` and for the session |
| `src/features/<name>/` | The screens, a folder for each                                                   | itself, `#ui`, `#api`, `#i18n`, `#lib`, react, the hooks of react-router |                                                                  |
| `src/app/`             | The shell, the routes, the gate of the session                                   | itself, `#ui`, `#api`, `#i18n`, `#lib`, `#features`, react, react-router |                                                                  |
| `src/i18n/`            | The languages: how a text is found, and how a failure is said                    | itself, `#lib`, react                                                    |                                                                  |
| `src/lib/`             | Small helpers: how a number or a date is written, a path, bytes, a value of KMIP | itself                                                                   | `localStorage`, in `kept.ts`: the theme and the language         |

So a screen cannot have a `<div>`, a class, a colour, a `fetch` or a text of its own, nor use the inside of a
component or of another screen. What it lacks is added to `src/ui/`, for every screen.

`test/` has what the tests share (`#test`), `scripts/` the checks and the server of the examples, and
[`api/`](api/README.md) the contract with the server: a change of the API begins there, and
`npm run api:types` brings it here.

## The vocabulary of the components

The same thing has the same name in every component.

- **`label`** is the name of what is pressed, filled in or looked for: a string, and always needed. A
  screen reader says it. What is read has its text as `children`: `Text`, `Heading`, `Code`, `Link`.
- **`title`** and **`description`** are those of a part of the page, of a dialog or of a state.
- **`tone`** is what a colour says: `neutral`; `accent`, for the main action of a view and for where one is; `quiet`, for a
  button that is seldom pressed; and the states, `success`,
  `warning`, `danger` and `info`. A state always has an icon and a word too. A component takes the ones
  that make sense in it.
- **`size`** is `small`, `medium` or `large`. The one nobody writes is `medium`.
- **`gap`** is the space between things: `none`, `tiny`, `small`, `medium`, `large`, `huge` or `vast`. Only `Stack`,
  `Inline` and `Grid` take it. No component puts a space around itself.
- **`onPress`** is what a button does. **`onChange(value)`** gives the new value and not an event.
  **`onClose`** asks to be closed. **`onSubmit`** and **`onConfirm`** may give a promise: while it is pending
  the button is busy, and if it fails its message is shown there. So what they call lets its error go out.
- **`actions`** are the buttons and links of a part, already made: `actions={<Button … />}`.
- **`items`** is what a component has several of, each with a `label` or a `title`; **`rows`** are those of a
  Table, which come as the server gives them.
- **`at`** is a moment as the server gives it, and **`to`** a path of the console.
- **`kind`** and **`name`** are those of `useNamed()`: `StatusBadge` takes them instead of a word and a tone. In a
  control, **`kind`** is what is written in it, as that of a setting: `duration`, `address`.
- **`busy`** is that it is being done; **`done`**, that it was just done; **`disabled`**, that it cannot be done.
- **`why`** is the reason for which an item of a `Menu` cannot be done now, read in the menu itself.
- **`aside`** is what goes in the narrow column of a `Split`: the facts of a thing, beside what one works with. In a window of
  1280 px there is room for both. In a narrower one it goes under the rest, or before it with `asideFirst`, which is for what one
  has to see. What comes next, as a list that grows, is its `after`: put after the `Split`, it would leave a hole under what is shorter than the aside.
- **`facts`** of a `PageHeader` are what one has to see of a thing in any window: whose it is, its identifier.
- **`mark`** is what is drawn before a label and says nothing more: the `KeyMark` of an object that is chosen in a `RadioGroup`, a flag.
- **`compact`** is a choice of the whole page as a button alone: the flag of `LanguageSwitch`, the sun or the moon of `ThemeSwitch`.
- **`chosen`** is the item of a `Menu` that is so now, in one that is a list of which one is always chosen.
- **`quiet`** is for the name that a thing has in KMIP, beside its word: `Code`.
- **`size`** of a `LineChart` says its weight too: `large` is the one for which the screen is opened, and `small` those that are only there.
- **`marks`** are what the list of `Panes` says of a part, each in two or three words: "1 waits".
- **`lead`** and **`filled`** are for one thing of a view: the number, or the answer in an `Alert`, for which it is opened; and what stops the server.
- **`hint`** and **`error`** are the texts under a control. With an `error` the form is not sent.
- **`path`** is the place of what a control has, as the server writes it: `clients[1].name`. What the server says
  of that place is shown there by itself, and `GoTo` takes the page there, with a `Form` or without one.
- **`value`** is what the contract takes: a number of seconds, an instant in UTC, bytes in hexadecimal. A screen
  reads no text. `undefined` is that nothing is written, and what is wrong is not given.
- **`children`** of a choice (a `Switch`, an option of `RadioGroup`) are the controls that it needs, which are there
  only while it is made.
- **Ids** are made with `useId`, inside of the component. A screen never writes one.
- A property that may be left out is `name?: Type | undefined`, so that it can be passed on.
- **Nothing takes `className` nor `style`.**

## The texts, and the languages

No text for a person is written in a component nor in a screen: ESLint refuses it, between two tags and in
the properties that carry one (`label`, `title`, `aria-label`…). Each folder has its own, so that two
people who write two screens change no line of each other: `src/ui/`, `src/app/` and each
`src/features/<name>/` have three files.

- `texts.en.ts`, the source: `export const en = { … }`, in alphabetical order. A text is a string, or a
  function of what it says: `found: (keys: number) => count(keys, { one: "key", other: "keys" })`. They may be
  in groups.
- `texts.es.ts`, and one for each language: `export const es: typeof en = { … }`. One that is missing, or
  that is given something else, fails the typecheck.
- `texts.ts`: `export const useTexts = catalogue({ en, es })`, and nothing else.

A component reads them as `const t = useTexts()`, always with that name, and then `t.found(3)`. A test looks
for `t.` and the name, and fails if nothing uses a text.

- **Numbers, dates, sizes and lengths of time** are written by the language too: in a component,
  `useFormats()`, and a date is most often a `Moment`; in a file of texts, `const { count, duration } = formats.es`. A plural is `count`.
  `duration` and `size` round, for what is measured; the value of a setting is `exact`: "90 seconds", "1 MiB".
- **A sentence is one text**, and is not made of pieces: the next language puts them in another order. With
  a component inside it, make it a name and its value: `Address:` and then the `Code`.
- **What the server says in English is shown as it comes**, with `<Text fromServer>`: a notice, why
  something is refused. It is never translated by guess.
- **What has a name that does not change is translated by it**, with `const named = useNamed()`: the kind, the
  name, and what the server says of it, which is what is shown if the page has no text.

  ```ts
  named("state", object.state, object.state);
  named("metric", metric.name, metric.help);
  named("metric", `${metric.name}{reason=${reason}}`, reason); // a value of a label of it
  named("reason", reason.code, reason.text); // what is wrong with the server
  named("task", task, task); // what takes long, of `under_way`
  named("journal", entry.kind, entry.kind); // what is half done
  named("capability", `call.${call}`, call); // what the plugin can do, with its field before
  named("setting", setting.id, setting.title, "title"); // by its id: two may have the same path
  named("setting", setting.id, value.summary, { value: value.value });
  named("kmip", "Create", operation.summary);
  named("kmip", "Create.request.Attributes", field.summary); // empty, if it has only the name of the field
  ```

  A state is most often shown with its badge, which has the tone too. Its `kind` is `state` for that of an object,
  `backend`, `run` (what takes long), `verification` (the audit chain), `outcome` (a line of the audit trail,
  taken apart by `outcomeOf` of `#lib/outcome`) and `node`. The last has no name in the contract: it is `not_serving`
  without `can_serve`, `degraded` if the list of that name has something, and `serving`.

  ```tsx
  <StatusBadge kind="state" name={object.state} />
  ```

  Its texts are in `src/i18n/names.*.ts`, and what is there in English has to be in each language. The types
  refuse a `Sentence` of the contract as a name.

- **The help of the server**, of each setting and of each operation, field and attribute of KMIP, is in
  `src/i18n/help.*.ts`: by its name, the English of the server **and** what the page says for it.

  ```ts
  Activate: ["Lets an object be used.", "Permite que un objeto se empiece a usar."],
  ```

  It is used only while the server says that same English. A newer server, or a plugin of somebody else, that says
  another thing is shown in English: an old translation could say what is no longer so. `npm run test` lists every
  help of the examples of the contract that a language lacks, has of another English or has left over, and fails.
  - `help.en.ts` has the few that the page says better in English too, because its control is not what the server
    thought of: "in seconds since the Unix epoch" beside a calendar. An empty one is not shown, in any language.
  - A help that has only the name of its field ("Rotate Date.") is not shown, and needs no translation.
  - An error, a notice or a line of the log is not help, and stays as the server says it.

- **A failure** is said with `useFailureText()`, by its `code`. `DataView`, `Form`, `ConfirmDialog` and
  `ErrorState` do it already.
- **The names of KMIP are those of the standard** in every language: `Activate`, `Unique Identifier`.
- The Spanish is that of Spain, plain, and speaks of what happens and not to anybody: "Volver a intentar",
  "Hay que leerlo otra vez".
- The gallery, the tests and the errors of a programmer are in English.

**Another language**, French for example:

1. Its line in [`src/i18n/language.ts`](src/i18n/language.ts). The typecheck then says every file that lacks it: the
   `texts.fr.ts` of each folder, `names.fr.ts` and `formats.ts`.
2. Its flag in `src/ui/LanguageSwitch/Flag.tsx`, which the typecheck asks for too, drawn there in a few lines.
3. `src/i18n/help.fr.ts`, copied from `help.es.ts`: the English of each pair stays, and the other half is
   translated. It goes in `named`, in `names.ts`, with the help in English after it, and in `others`, in
   `help.test.ts`, which then lists what is missing.

## The controls, and what each is for

A form is made from what the server describes, and each kind of thing has its control.

| A setting (`describeConfiguration`)       | Its control                                                                                            |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `boolean`                                 | `Checkbox`                                                                                             |
| `integer`, `duration`, `size`             | `NumberInput`, with the same `kind`, `minimum` and `maximum`; `otherwise` is the default               |
| `text`                                    | `TextInput`, with its `pattern`, `maxBytes` and `known`                                                |
| `address`                                 | `TextInput` with the kind `address`, or `ip-address` if it may not be a name                           |
| `file`                                    | `TextInput` with `code` and `known`, and the kind `whole-path` if it has to start at the root          |
| `fingerprint`                             | `FingerprintInput`                                                                                     |
| `choice`                                  | `RadioGroup` if its values are explained, and `Select` if not                                          |
| `secret`, `free`                          | `SecretInput`, with the `format` of the setting, or `free`                                             |
| `list` of names of KMIP (`names_of_kmip`) | `CheckboxGroup`                                                                                        |
| `list` of blocks                          | `BlockList`, whose `title` is the setting that `named_by` says                                         |
| Any other `list`                          | `ItemList`, with the control of its items; with `choices` and `ordered` if they are a `choice`         |
| `block`                                   | `Switch` with its settings inside if it `turns_on` something; `Section` or `Disclosure` if it does not |
| `one_of`                                  | `RadioGroup`, where each option has its setting inside                                                 |
| `cases`                                   | None: what is drawn is the setting of the first case that holds                                        |

| A value of KMIP (`describeKmip`)              | Its control                                                                                    |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `Enumeration`                                 | `Select`                                                                                       |
| `Integer` of a mask                           | `MaskInput`                                                                                    |
| `Integer`, `LongInteger`                      | `NumberInput`                                                                                  |
| `Interval`                                    | `NumberInput` with the kind `duration`                                                         |
| `Boolean`                                     | `Select`, because nobody said "no" by leaving it alone                                         |
| `TextString`, `Identifier` and the references | `TextInput`, or `TextArea` for a long text; with the type `password` if it is `secret`         |
| `ByteString`                                  | `BytesInput`, with `secret` if it is                                                           |
| `BigInteger`                                  | `BytesInput` with the form `hexadecimal`: in the JSON it has `0x` before                       |
| `DateTime`                                    | `DateTimeInput`                                                                                |
| `Structure`                                   | `Disclosure` with its fields, and `BlockList` if it is repeated                                |
| Any other that is repeated                    | `CheckboxGroup` for an `Enumeration`, and `ItemList` for the rest                              |
| One that may be of several types              | A `Select` for the type, and the control of that one                                           |
| `@attributes`                                 | `ItemList`, whose `choices` are the attributes that are left and whose `title` is that of each |
| `@attribute`                                  | `Select` for which one, and the control of that one                                            |
| `@object`                                     | Its fields, and over them a `PemInput` for a certificate or a key of a pair, which fills them  |

**`KmipFields` is that second table**: it is given the description, some fields of it (those of a request, or of one
structure), what they are `of` (`"Revoke.request"`, to find their help) and their values, which go to `useAskKmip` as they are. What the server finds wrong is at its control if the `Form` has it in `errors`. A screen that asks for a few things in other words puts
its own controls.

- **A setting that nobody wrote is not in the file**, and that is `undefined`, an empty text or no block. To take
  out one that is written, `actions` puts a small button beside its label.
- **What a form lacks is said when it is sent**, and not before: at each control, until it is mended, and with several, in a
  summary at the top that takes the focus and goes to each. With one alone the focus goes to it. `Form` does it by itself: a
  screen says what is `required`, what is an `error` and why it is `unfinished`, and does not disable the button.
- **What the server finds wrong** goes to `Form`: that of a call that fails, by itself; that of `validate`, in
  `errors` and `warnings`. Each is put at its `path`, and together at the top.
- **`changed`** on a `Form` asks before going to another page with something that is not saved. **`long`** puts its
  buttons first, and keeps them in sight: for one that is more than a screen. **`idle`** is that there is nothing to send
  yet: then there is no button that sends.
- **A list that the server filters by many things, or by parts of them**, has a `FilterBar`: one writes in it
  (`state: Active and not owner: app pay`), or adds filters, and each counts at once. A screen says its `fields`, keeps what the bar
  gives in the address, and asks the server for what `filtersOf` makes of it. The language is in
  [`filters.ts`](src/lib/filters.ts), and the server never reads it. In the cells of its table, `CellFilter` makes a filter of a value.
- **One that is filtered by a few things** has its controls in `Filters`, with `onSubmit`. Three or four are in sight and the rest go in its `more`; with an `onRemove`, what is filtered is taken away one by one.
- **A secret is not kept**: `SecretInput` and `PemInput` drop what was written once they give what it is worth. Of
  the others, whoever sends them empties them, but where a key is used: what was given is read
  beside what came back, until one goes away.

## Add a component

Look in the gallery first. A variant more in a component that exists is better than another component.

1. Make `src/ui/Name/` with four files. `StatusBadge` is a small one to copy, and `TextInput` is the one for
   a control of a form.
   - `Name.tsx`: the component. Each property has its line of documentation, unless its name and type say
     it all. Use what the browser gives before writing it: `<dialog>`, the Popover API, `<details>`.
   - `Name.module.css`: its look, with the tokens of [`tokens.css`](src/ui/tokens.css). A colour, a size, a
     space, a radius, a shadow or a time of its own is refused, and the letters are those of [`fonts.css`](src/ui/fonts.css). What is as wide as its text, as a button is,
     says `inline-size: fit-content`: a `Stack` makes the rest as wide as itself. If a token is missing, add it there, in its
     group; a colour has its two values, and its pair in `tokens.test.ts`.
   - `Name.gallery.tsx`: `export const gallery: GalleryEntry`, with when to use it and every variant and
     state. It is written with the rules of a screen, because it is an example of one.
   - `Name.test.tsx`: what it does, with the keyboard, asked by role and name. `axe` looks at every sample
     of the gallery by itself; what only appears after something is pressed calls `expectAccessible` in
     its own test.
2. Add its line to [`src/ui/index.ts`](src/ui/index.ts), in alphabetical order.
3. An icon is a line of `src/ui/Icon/Icon.tsx`, drawn in a square of 16.

## Add a screen

1. What it asks the server, which is a hook of `#api`: [below](#ask-the-server).

2. The screen, in `src/features/<name>/`, with its three files of texts:

   ```tsx
   export function NodesScreen() {
     const t = useTexts();
     const nodes = useNodes();
     return (
       <>
         <PageHeader
           title={t.title}
           description={t.description}
           actions={<RefreshButton answer={nodes} />}
         />
         <DataView
           answer={nodes}
           what={t.nodes}
           skeleton="table"
           empty={{
             when: ({ items }) => items.length === 0,
             title: t.none.title,
             description: t.none.description,
           }}
         >
           {({ items }) => (
             <Table
               caption={t.title}
               captionHidden
               columns={columns}
               rows={items}
               rowKey={({ id }) => id}
             />
           )}
         </DataView>
       </>
     );
   }
   ```

   `PageHeader` goes first and outside of `DataView`: the focus goes to its title when the route changes.
   `DataView` draws the four states of what the server gives (it is coming, it failed, there is none, it is
   here), and is the only way of doing it. What changes the question (filters, a search, a form) goes outside of the
   `DataView` that it changes: while the answer comes, or when there is none, what is inside is not there.

3. Its line in [`src/app/screens.tsx`](src/app/screens.tsx), from which the navigation and the routes are
   made. Its name in the navigation is a text of
   `src/app/`, and so is that of its `group`, whose screens go together. A page that is not in the navigation, such as that of one object, goes in the `inner` of its
   screen, and has its `Breadcrumbs` over its `PageHeader`.
4. Its test, with `render`, `serve` and `example` of `#test`: `serve` says what the server answers to each call,
   and fails if something else is asked; `example` is what the contract gives as the answer of one.

   ```tsx
   serve({ "GET /api/v1/nodes": { json: { ...example("listNodes"), items: [] } } });
   render(<NodesScreen />);
   ```

   One that reads a name in its address is given both: `render(<Screen />, { at: "/nodes/7", route: "/nodes/:id" })`.

Besides:

- **A list that comes in pages** has a `ListFoot` under it: how many are shown, and the way to see more. A page
  may have no items and a `next`, so the list is empty only when it has neither.
- **What the server gives as `null`** is given as it is to a `Table` or a `KeyValueList`, which say that there is none.
- **A secret is a `Secret`**, which takes no value, and one that can be given is a `SecretInput`, which has it
  inside. The answer of an operation of KMIP is a `JsonTree`, which has to be told the tags that are secrets.
- **What a program calls a thing** is an `Identifier`: it is cut when it does not fit, said whole and copied. The
  screen of a row is the `rowTo` of its Table, and then its first cell is the link and what copies it goes in
  `rowActions`.
- What the session may not do is not shown: `useMay("change")`. The server refuses it anyway.
- **To send somebody to a setting**, its place in the file is the address: `/configuration?setting=clients[2].operations`,
  percent-encoded. Who knows a client by its name and not by its number gives the `id` of the setting and a `name=` for
  each block it is inside of: `/configuration?setting=clients[].users[].name&name=reports&name=ana`.
- What destroys or opens something is asked with `ConfirmDialog` and `tone="danger"`, which has the name of
  the thing typed. There is no other way of asking.
- **A file** of what is here already is a `DownloadButton`. What has to be asked for, or may be a secret, is saved
  with `saveFile(name, content)` in the `onConfirm` of a `ConfirmDialog`, straight from the answer: it is busy
  meanwhile and says why it failed, and what the file has is never in a state.
- **Many parts of one thing** are `Panes`, with their list at the side; two to five are `Tabs`. What is half written in one
  stays while another is looked at, and going to a `path` that is inside chooses it.
- **From anywhere to a screen or to an object** one goes with the `Jump` of the bar (Ctrl+K). A new screen is in it by its
  line in `screens.tsx`, and a new form of KMIP by its line in `src/features/kmip/tasks.ts`.
- **How the server is has four words**, the same in the bar, in the overview and in the nodes: "Available", "Available, with
  warnings", "Unavailable" (it answers, and cannot serve) and "Unreachable" (it does not say how it is).
- **What the server is for** is the `EnvironmentLabel` beside them, "Not for production", with the notices of the server
  whole behind it.
- **Who is here** is the `Profile` at the foot of the navigation, with what they may do, when the session ends, the
  language, the theme, the way out, and the version and the licence of the server.
- **The mark of the `Logo`** is one drawing, in `src/ui/Logo/mark.ts` and in `src/app/icon.svg`: a test compares both. The name
  beside it is what the server says.
- **What the server is built on** (`product.built_on`) is always in sight, at the foot: its licence asks for it.
- **An object is known by its `KeyMark`**, a small blade that is cut by its identifier: before its name in a list, and large
  on its page. Only objects have one, and its state is said beside it, with a `StatusBadge`. Where its state is not known, it is given none.
- **The page of one thing** gives its `PageHeader` a `mark` and a `status`, which go with its name.
- **A log** is an `EventList` with `byDay`: each day has its title, and each line its hour.
- **A new object has beside its form what will be made**, in a sentence, from the same values that are sent.
- **A server may have several organisations, its [tenants](../docs/tenants.md)**, and two objects of two of them may have the
  same identifier. So the address of an object is `objectPath(id, tenant)` of `#lib/tenant`, and the key of a row has both.
  Most servers have one, `default`, and then no word of it is shown: `useTenants().of(tenant)` is what to say, or nothing, and
  `TenantName` says it, under the client or, where no client is said, under the object. The page knows of them only by what
  it was answered already: it asks for nothing to know.
- **What somebody from outside wrote is a `Name`**: that of an object, a client or a user, the subject of a certificate. It writes
  what is not seen, as a new line or a mark of direction, keeps apart from what is around, and is cut in a list; `whole` is for the
  page of what it names. In a text that is made with one inside, `cut(visible(name))` of `#lib/visible`. A `ConfirmDialog` that asks
  for a name is given its `id` too, for a name that nobody can type.
- **What this server does not do yet is not offered**: `useDoes("runComparison")` says whether it does a call of the contract, and
  `NotYet` goes in the place of what needs it. A call that is asked for all the same says so by itself, with nothing to try again.
- **What an address asks for and the page does not take is said**, with `NotTaken`. What the server finds wrong in a filter is at
  its control, if `Filters` has the `error` of the list and the control its `path`.
- **What ends or limits an object for ever says so before it is done**, with `NoWayBack` and `oneWaysIn` of `#lib/oneWay`.
- **If the session ends while a form is `changed`**, it waits, not drawn, for the same user of the same client. A control of a secret
  empties itself then, and so does what KMIP answered: what else may be one does it with `whenForgotten` of `#lib/forgotten`.
- **What an object is, exactly, is an `ObjectKind`**: "Symmetric key · AES-256", with the name of KMIP in its tooltip. Its state is said as
  the standard writes it in every language, and `explained` on its `StatusBadge` says what it means.
- **An object is named with an `ObjectName`** wherever it is: its mark, its name, and its identifier under it. A list of them is an
  `ObjectTable`, with the same columns everywhere. How a line of the audit trail ended is an `Outcome`.
- **To wait, to be done, to be refused, not to be done and to have no answer are five things**, and look so. A problem of the
  contract is always of what was not done. Only without one, because nobody answered or what came cannot be read, it is
  not known: `Fate`, in `src/features/kmip/`.
- **An address asks for nothing that leaves a line in the audit trail and that nobody pressed**, but what the screen is
  opened for: a search of KMIP that comes in it is written in the form, and waits.
- How an action ended is said with `useToast()`. What has to be seen until it is over is an `Alert`.
- **What comes under a form because it was sent** goes in an `Arrival`, which brings it into view and gives it the focus.
- A text of the server is a text. It is never an address: `Link` takes a path of the console,
  `` `/objects/${encodeURIComponent(id)}` ``, and shows as a text what is not one.
- The name of the product is what the server says (`useSession().product.name`), never one written here.
- Nothing is kept in the browser but the theme and the language.

## Ask the server

There is a hook in `#api` for each call of the contract, and **a screen needs nothing else**: no `fetch`, no type
of its own, no timer. It is named after the `operationId` in [`api/openapi.yaml`](api/openapi.yaml), which says what
the call does. `get` and `list` are left out (`listNodes` is `useNodes`, `getStatus` is `useStatus`), and the rest is
whole (`runComparison` is `useRunComparison`, `describeKmip` is `useDescribeKmip`). What the contract calls each
thing is `Schemas["Client"]`.

**To look.** It asks once, when the screen opens, and again only with `RefreshButton`. It has no timer, and that is
on purpose: almost every call prolongs the session, and those of one thing leave a line in the audit trail. The session, the status, the metrics
and the two of the overview, the summary and the infrastructure, do neither, and are asked for by themselves.

**A list may be brought up to date by itself while it is seen**, if its call takes `refresh` and is in `refreshedEvery`, in
[`queries.ts`](src/api/queries.ts): `useObjects(filters, true)`. Then `Live` goes in the place of `RefreshButton`, with its `live`, and
`isLive` on the `ObjectTable` marks what changed for a moment. It stops while nobody looks at the page, asks less often if the
server does not answer, and asks in one question for all that is seen, up to 200.

```tsx
const { id } = useParams();
const object = useObject(id);

<DataView answer={object} what={t.object} empty="never">
  {({ owner, names }) => …}
</DataView>;
```

**A list with pages**: the objects, the audit trail, the journal, and the users and the tickets of a client. `items`
has those of all the pages that came, and `foot` is what `ListFoot` draws under them: how many are shown, whether there
are more, how to ask for them, and why they did not come. What each page says besides is in `pages`, such as how many
objects there are: `found={pages[0]?.found}`. `whole` is that there is no other: a page may have nothing, and more behind
it.

```tsx
const lines = useAuditLines({ client, operation });

<DataView
  answer={lines}
  what={t.lines}
  skeleton="table"
  empty={{
    when: ({ items, whole }) => whole && items.length === 0,
    title: t.none.title,
    description: t.none.description,
  }}
>
  {({ items }) => (
    <>
      <Table … rows={items} />
      <ListFoot {...lines.foot} />
    </>
  )}
</DataView>;
```

"Refresh" begins again by the first page, and so does each new visit to the screen. Who goes _back_ to it finds the pages that
there were and its place, and nothing is asked again. A filter that is `undefined` or
an empty text is not sent.

**To change something.** `mutateAsync` gives a promise, which is what `Form` and `ConfirmDialog` wait for: while it is
pending the button is busy, and if it fails they say why. It is never tried again by itself, and it says itself what it
makes old (`hooks.ts`): that is asked for again if it is on the screen, and if not when somebody goes there. A call
with nothing to say is given `{}`.

```tsx
const accept = useAcceptRestored();

<ConfirmDialog
  …
  onConfirm={async () => {
    const { half_done } = await accept.mutateAsync({});
    toast({ tone: "success", title: t.accepted(half_done.length) });
  }}
/>;
```

What is wrong with each value that was sent is in the error: `error.problem?.errors`, with the `path` and the `why` of
each.

**What takes long**: the check of the audit chain, a comparison and an adoption. The change begins it, and the look has
`underWay`, which is `true` until the status says that it ended. Then the look asks for how it went, once, by itself.

```tsx
const run = useComparisonRun();
const begin = useRunComparison();

<Button
  label={t.compare}
  busy={run.underWay}
  onPress={() => {
    begin.mutate({});
  }}
/>;
```

`useUnderWay("adoption")` says it of any of the three with no other question.

**KMIP.** `useAskKmip` gives a function that does an operation, by the name and the fields of the standard and with
plain values, which the server makes a message of KMIP of. `useKmip` says which ones may be asked for, and is asked only if `useMay("kmip")`.

```tsx
const ask = useAskKmip();

const made = await ask("Create", {
  ObjectType: "SymmetricKey",
  Attributes: {
    CryptographicAlgorithm: "AES",
    CryptographicLength: 256,
    CryptographicUsageMask: ["Encrypt", "Decrypt"],
    Name: [name],
  },
});
navigate(`/objects/${encodeURIComponent(kmipText(made.UniqueIdentifier))}`);
```

- **If KMIP refuses it, the promise fails** with a `KmipError`, whose `code` is the _Result Reason_. So a form or a
  dialog says it as any other failure. What the server refuses before KMIP has it is an `ApiError`, as that of any call, and
  with no `problem` in it nobody answered: it may have been done.
- The fields of each, and their types, are in the description that the server gives of KMIP
  (`useDescribeKmip`), from which the general form is drawn too. How each kind of value is written is in
  [`src/lib/kmip.ts`](src/lib/kmip.ts): a mask is a list of names, bytes are hexadecimal, a date is a `Date` or its text, and what may
  be there several times is a list, with one too. A value that is not of the usual type says its own:
  `{ type: "NameReference", value: "payroll" }`.
- It is in KMIP 3.0 unless a third argument says another version.
- In a test, `exampleKmip("Encrypt")` and `refusedKmip()` of `#test` are what the server answers, to `"POST /api/v1/kmip/operations/*"`,
  and `lastKmip(asked)` is the last operation that was asked for: it fails if it is not what the contract takes.
- Of `#lib/kmip` too: `kmipAttributes(description, object.attributes)` reads the attributes that `useObject` gives, and
  `kmipText` writes any value in a line.
- **What comes back may be a secret.** No cache has it: do not put it in one. `JsonTree` shows it whole, with `secrets={kmipSecrets(description, operation)}`: what is in those tags is not drawn.

## What is checked

| Check                       | What it refuses                                                                                                                                                       |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `format:check`, `typecheck` | What prettier would write in another way; any type that does not fit, `any` among them; a text that a language lacks                                                  |
| `lint`                      | What a folder may not do; what a keyboard or a screen reader could not use; a text that is not in the catalogue; HTML made from a text, `eval`                        |
| `lint:selftest`             | A rule of the folders that does not refuse what it should: `lint-selftest/` has a file that breaks each one                                                           |
| `check:tokens`              | A colour, a size, a space or a time in a style sheet that is not a token, or one that does not exist                                                                  |
| `check:ui`                  | A component without its test, its entry in the gallery or its line in `index.ts`                                                                                      |
| `check:contract`            | A contract that is not valid, and an example that does not fit it: [how](api/README.md#how-it-is-checked)                                                             |
| `check:api`                 | `src/api/schema.ts` when it is not that of the contract                                                                                                               |
| `check:kmip`                | `api/kmip.openapi.json` when it is not the one that the description of KMIP makes, or is not valid OpenAPI                                                            |
| `test`                      | Among others, a call of the contract with no hook, a text that nothing uses, what `axe` finds in every sample of the gallery, and a contrast under AA in either theme |
| `check:dist`                | In what was built: a script or a style inside the page, a `data:` address, another place, the gallery, the examples                                                   |

**What no check sees**, and somebody has to look at in a browser: how it looks, in both themes and down to
360 px wide; what a `<dialog>` and a popover do with the focus and where a popover is, because the tests stand for them; and a real screen reader.

It is made for the browsers that have `light-dark()`: Chrome and Edge 125, Firefox 128, Safari 18, or later.

## Licence

AGPL-3.0-only, as the server. The packages that go in the page are under the MIT licence, and its two letters,
Sofia Sans and JetBrains Mono, under the SIL Open Font License 1.1. The build writes their texts in `dist/licenses.md`.

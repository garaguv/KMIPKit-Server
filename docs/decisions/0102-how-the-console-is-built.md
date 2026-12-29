# 0102. How the console is built

**Status:** Accepted · 2026-12-27

## Context

The server gets a web console. Who may use it is decision 0100, and what the server answers to
it is [decision 0101](0101-the-api-of-the-console.md). This one is the page: what it is made of,
and how it stays one thing when many screens are written by different people at the same time.

Three things weigh on it. It is a page from which a whole server is operated, so what gets into
it from outside is a way in. It is inside of the executable, so a package that goes in it goes
in the server. And it is for somebody who looks at it when something is wrong: it has to be read
at once, with the keyboard too.

## Decision

1. **A single-page application in `console/`**, with TypeScript at its strictest, React, Vite,
   React Router and TanStack Query. The built page is only files, and the server gives them:
   there is no other program to run.
2. **Four packages go in the page, and no other**: `react`, `react-dom`, `react-router` and
   `@tanstack/react-query`. Two more have no code: `@fontsource-variable/sofia-sans` and
   `@fontsource-variable/jetbrains-mono`, the letters, which the server itself gives. A page in English
   or in Spanish asks for some 80 kB of them, once. A package more is a decision. These were looked at and left out:

   | What | Why not |
   |---|---|
   | A kit of components | It would bring its look, its hundreds of files and its faults, and a screen would still need rules to use it in one way. What is needed is some forty small components |
   | A framework of CSS, or CSS written in the code | The first puts the look in each screen, which is what is not wanted. The second adds styles to the page while it runs, which is what the policy of the console is there to stop |
   | A package of languages (`i18next`, FormatJS) | A text here is TypeScript: a format of messages of its own, with its reader in the page, would give less than what the types check |
   | A package of icons, of dates, of charts, of forms or of state | An icon is a line of a table; `Intl` writes dates; a chart is SVG; a form is that of the browser; what the page knows is what the server said, and TanStack Query has it |
   | A framework that draws in the server | It needs Node running beside the server |
   | Plain HTML made by the server | It would be less code. Every possibility of the configuration, with what is wrong with each value while it is written, is where it would stop being less |

3. **What the browser gives is used first**: `<dialog>`, `<select>`, the validation of forms,
   `Intl`, and `light-dark()` for the two themes. It asks for browsers of 2024 or later.
4. **The reuse is a rule and not a wish.** `src/` has five folders and each may do some things.
   Only `ui/` has HTML elements and CSS; only `api/` speaks with the server; a screen puts
   components and hooks together and imports nothing of another screen. ESLint refuses the rest,
   and no comment turns it off. A rule that stopped working would not be noticed, so a folder of
   files breaks each of them, and the check fails unless ESLint refuses every one, for that
   reason.
5. **The look is made of tokens.** Colours, sizes, spaces, corners, shadows and times are in one
   file, and a style sheet that writes one of its own fails. A test measures the contrast of the
   pairs that are read together, in both themes.
6. **Every component has its test and its entry in a gallery**, and a check says which has not.
   The gallery is in the development build alone. `axe` looks at every sample of it with nothing
   to write.
7. **The page asks when the user does.** Almost every call leaves a line in the audit trail and
   prolongs the session, so nothing is tried again by itself, nor asked again on a timer or
   because the window has the focus: there is a button. The session, the status, the metrics and the two of the
   overview ([decision 0105](0105-the-overview-of-the-server.md)) do neither, and are the only ones on a timer, with the list of the objects since
   [decision 0106](0106-a-list-that-is-filtered-and-looks-by-itself.md). The list is closed: the hook of the others has
   no such option, and only one file may use TanStack Query for it.
8. **The password goes from the form to the request.** It does not go through the mutations of
   TanStack Query, which keep what they are given. When any call says that nobody is signed in,
   one place forgets everything the server had said. Nothing is kept in the browser but the
   theme and the language.
9. **The page is in several languages: English, which is the source, and Spanish.** The language is
   that of the browser, or English, and a switch chooses another. Each folder has its texts in a
   file for each language, typed from the English one: what a language lacks does not compile. A
   text is a string or a function, so the words, the plurals and the order of a sentence are of the
   language; `Intl` has the numbers and the dates. ESLint refuses a text that is written in a
   component, and a test fails for one that nothing uses. What the server says in English is shown
   as it comes. What has a stable name, such as the code of an error, is translated by that name,
   and if the page does not know it the server speaks. The help of a setting, or of an operation, a
   field or an attribute of KMIP, is kept with the English that it translates, and is used only
   while the server says that same English. The names of KMIP are those of the standard
   in every language. The code, the gallery and these pages are in English.
10. **What is built is read before it is trusted.** A check looks in `dist/` for what the policy
    of the console would stop, for the address of another place and for what is of development.
    `npm run preview` gives it under that same policy.
11. **The packages are pinned to one version, with their lock file, and their scripts never
    run** (`ignore-scripts`). The CI checks their signatures, and that those that go in the page
    have no known fault. The page carries their licences.

### Some packages are held where they are not said to fit

- ESLint is at 10, and the two plugins that look at React and at accessibility say that they fit
  up to 9. ESLint 9 has no support any more. They are joined with `overrides`, and
  `lint:selftest` is what says that their rules still refuse what they should.
- TypeScript is at 6.0 and not at 7, because typescript-eslint does not read 7 yet. What writes the
  types of the contract, `openapi-typescript`, says that it fits up to 5: it is joined in the same
  way, and what it writes is compiled with the rest.

## Consequences

- A screen that needs something new takes longer: the component is made first, for everybody.
- The console is some 240 MB of packages for whoever develops it, and none for whoever runs the
  server.
- To build the server with its console needs Node too; without it, the server is built as
  always.
- There is no browser in the tests. They look at the page as a program does, by its roles and
  names; how it looks, and what a modal dialog does with the focus, somebody has to see.

// What each folder of src/ may do, and what a refusal says. eslint.config.js turns it into rules, and
// scripts/lint-selftest.ts fails unless a file of lint-selftest/ proves every text of `refusals`.

export const refusals = {
  html: "No HTML element here: use a component of #ui, or add one there with its test and its entry in the gallery.",
  createElement: "No element made by hand: write JSX, with the components of #ui.",
  classOrStyle:
    "A component takes variants (tone, size, gap…), never className nor style. If a variant is missing, add it to the component.",
  css: "No CSS outside src/ui/: the look is in the components.",
  importsUi:
    "src/ui/ knows nothing of the server nor of the screens: it imports itself, #lib and react.",
  importsApi:
    "src/api/ imports itself, #lib and react. TanStack Query is only for queries.ts, which decides what may be asked on a timer, and for the session.",
  importsLib: "src/lib/ has small pure helpers: it imports itself and nothing else.",
  importsFeature:
    "A screen imports its own folder (./), #ui, #api, #lib, react and react-router: nothing of another screen, nor of the inside of a folder.",
  routerNames:
    "Of react-router a screen uses the hooks (useParams, useNavigate, useSearchParams, useLocation, useBlocker): a link is the Link of #ui.",
  importsApp: "src/app/ imports itself, #ui, #api, #lib, #features, react and react-router.",
  importsUnknown:
    "src/ has five folders: ui, api, features, app and lib. A file outside them imports nothing.",
  dynamicImport: "No import() and no import.meta.glob here.",
  fetch: "Only src/api/ speaks with the server: use a hook of #api, or add one there.",
  storage: "Nothing is kept in the browser but the theme, and src/ui/ThemeSwitch/theme.ts does it.",
  navigate: "A screen goes to a path of the console, with Link or useNavigate, and nowhere else.",
  rawHtml: "Text is never made into HTML.",
};

/** The names a file may import: a list of what is allowed, so that what is new is refused. */
const only = (allowed, message) => ({
  regex: `^(?!(?:${allowed.join("|")}))`,
  message,
});

const inside = "\\./";
const lib = "#lib/";
const react = "react$";
const router = "react-router$";
const query = "@tanstack/react-query$";
const test = ["#test$", "vitest$", "@testing-library/"];

/** What src/features/ takes from react-router, and what src/app/ adds to it. */
const routerHooks = ["useBlocker", "useLocation", "useNavigate", "useParams", "useSearchParams"];
const routerOfApp = [
  ...routerHooks,
  "createBrowserRouter",
  "Outlet",
  "RouteObject",
  "useRouteError",
];

const syntax = {
  html: [
    { selector: "JSXOpeningElement > JSXIdentifier.name[name=/^[a-z]/]", message: refusals.html },
    { selector: "JSXOpeningElement > JSXNamespacedName.name", message: refusals.html },
  ],
  dynamicImport: [
    { selector: "ImportExpression", message: refusals.dynamicImport },
    {
      selector: "MemberExpression[object.type='MetaProperty'][property.name='glob']",
      message: refusals.dynamicImport,
    },
  ],
  rawHtml: [
    {
      selector: "AssignmentExpression > MemberExpression.left[property.name=/^(inner|outer)HTML$/]",
      message: refusals.rawHtml,
    },
    {
      selector:
        "CallExpression > MemberExpression.callee[property.name=/^(insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|parseFromString)$/]",
      message: refusals.rawHtml,
    },
  ],
};

const banned = (message, names) => names.map((name) => ({ name, message }));
const globals = {
  fetch: banned(refusals.fetch, ["fetch", "XMLHttpRequest", "WebSocket", "EventSource"]),
  storage: banned(refusals.storage, ["localStorage", "sessionStorage", "indexedDB", "caches"]),
  navigate: banned(refusals.navigate, ["open", "location"]),
};

/** The rules of some files. What is not said is refused. */
function folder({ files, imports, message, routerNames, may = [] }) {
  const refused = (table) =>
    Object.entries(table).flatMap(([name, entries]) => (may.includes(name) ? [] : entries));
  return {
    files,
    rules: {
      "no-restricted-syntax": ["error", ...refused(syntax)],
      "no-restricted-globals": ["error", { globals: refused(globals), checkGlobalObject: true }],
      "react/forbid-component-props": [
        "error",
        {
          forbid: ["className", "style"].map((propName) => ({
            propName,
            // What src/ui/ may dress: the link of react-router, and an HTML element whose name is in a variable.
            allowedFor: may.includes("html") ? ["RouterLink", "Tag"] : [],
            message: refusals.classOrStyle,
          })),
        },
      ],
      "no-restricted-properties": [
        "error",
        { object: "document", property: "cookie", message: refusals.storage },
        { object: "document", property: "write", message: refusals.rawHtml },
        { object: "navigator", property: "sendBeacon", message: refusals.fetch },
      ],
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "react",
              importNames: ["createElement", "cloneElement", "default"],
              message: refusals.createElement,
            },
            ...(routerNames
              ? [
                  {
                    name: "react-router",
                    allowImportNames: routerNames,
                    message: refusals.routerNames,
                  },
                ]
              : []),
          ],
          patterns: [
            only(imports, message),
            ...(may.includes("css")
              ? []
              : [
                  {
                    regex: "^\\./.*\\.(?:css|scss|sass|less|styl)(?:\\?|$)",
                    message: refusals.css,
                  },
                ]),
          ],
        },
      ],
    },
  };
}

const ui = {
  imports: [inside, "\\.\\./(?!\\.\\.)", lib, react, router],
  message: refusals.importsUi,
};
const api = { imports: [inside, lib, react], message: refusals.importsApi };
const helpers = { imports: [inside], message: refusals.importsLib };
const feature = {
  routerNames: routerHooks,
  imports: [inside, "#ui$", "#api$", lib, react, router],
  message: refusals.importsFeature,
};
const app = {
  routerNames: routerOfApp,
  imports: [
    inside,
    "#ui$",
    "#api$",
    lib,
    "#features/(?!gallery$)",
    react,
    "react-dom/client$",
    router,
    "react-router/dom$",
  ],
  message: refusals.importsApp,
};

const withTests = (rules, folderName, may = rules.may) =>
  folder({
    ...rules,
    may,
    files: [`src/${folderName}/**/*.test.{ts,tsx}`],
    imports: [...rules.imports, ...test],
  });

/** From the general to the particular: for a file, the last that matches is the one that counts. */
export const folders = [
  // A folder nobody foresaw has the strictest rules, and may import nothing.
  folder({ files: ["src/**/*.{ts,tsx}"], imports: ["$^"], message: refusals.importsUnknown }),

  folder({ ...ui, files: ["src/ui/**/*.{ts,tsx}"], may: ["html", "css"] }),
  // In the root of ui/ there is no "../" that stays in ui/.
  folder({
    ...ui,
    files: ["src/ui/*.{ts,tsx}"],
    imports: [inside, lib, react],
    may: ["html", "css", "dynamicImport"],
  }),
  folder({ ...ui, files: ["src/ui/ThemeSwitch/theme.ts"], may: ["storage"] }),
  // An entry of the gallery shows how a screen uses the component: with the rules of a screen.
  folder({ ...ui, files: ["src/ui/**/*.gallery.tsx"] }),
  // Some tests read the style sheets as texts.
  withTests(ui, "ui", ["html", "css", "storage", "dynamicImport"]),

  folder({ ...api, files: ["src/api/**/*.{ts,tsx}"], may: ["fetch"] }),
  folder({
    ...api,
    files: ["src/api/queries.ts", "src/api/session.ts", "src/api/ApiProvider.tsx"],
    imports: [...api.imports, query],
  }),
  withTests({ ...api, imports: [...api.imports, query] }, "api", ["fetch"]),

  folder({ ...helpers, files: ["src/lib/**/*.{ts,tsx}"] }),
  withTests(helpers, "lib"),

  folder({ ...feature, files: ["src/features/**/*.{ts,tsx}"] }),
  folder({
    ...feature,
    files: ["src/features/gallery/**/*.{ts,tsx}"],
    imports: [...feature.imports, "#ui/gallery$"],
  }),
  withTests(feature, "features"),

  folder({ ...app, files: ["src/app/**/*.{ts,tsx}"] }),
  // The only import(): the gallery, in the development build.
  folder({ ...app, files: ["src/app/routes.tsx"], may: ["dynamicImport"] }),
  withTests({ ...app, routerNames: [...routerOfApp, "createMemoryRouter"] }, "app"),
];

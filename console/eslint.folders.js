// What each folder of src/ may do, and what a refusal says. eslint.config.js turns it into rules, and
// scripts/lint-selftest.ts fails unless a file of lint-selftest/ proves every text of `refusals`.

export const refusals = {
  html: "No HTML element here: use a component of #ui, or add one there with its test and its entry in the gallery.",
  createElement: "No element made by hand: write JSX, with the components of #ui.",
  classOrStyle:
    "A component takes variants (tone, size, gap…), never className nor style. If a variant is missing, add it to the component.",
  css: "No CSS outside src/ui/: the look is in the components.",
  importsUi:
    "src/ui/ knows nothing of the server nor of the screens: it imports itself, #i18n, #lib and react.",
  importsApi:
    "src/api/ imports itself, #lib and react. TanStack Query is only for queries.ts, which decides what may be asked on a timer, and for the session.",
  importsLib: "src/lib/ has small pure helpers: it imports itself and nothing else.",
  importsI18n: "src/i18n/ imports itself, #lib and react.",
  importsTexts:
    "A file of texts has texts and nothing else: it imports #i18n for its formats, and the English one.",
  importsFeature:
    "A screen imports its own folder (./), #ui, #api, #i18n, #lib, react and react-router: nothing of another screen, nor of the inside of a folder.",
  routerNames:
    "Of react-router a screen uses the hooks (useParams, useNavigate, useSearchParams, useLocation, useBlocker): a link is the Link of #ui.",
  importsApp: "src/app/ imports itself, #ui, #api, #i18n, #lib, #features, react and react-router.",
  importsUnknown:
    "src/ has six folders: ui, api, features, app, i18n and lib. A file outside them imports nothing.",
  dynamicImport: "No import() and no import.meta.glob here.",
  fetch: "Only src/api/ speaks with the server: use a hook of #api, or add one there.",
  storage:
    "Nothing is kept in the browser but the theme and the language, and src/lib/kept.ts does it.",
  navigate: "A screen goes to a path of the console, with Link or useNavigate, and nowhere else.",
  rawHtml: "Text is never made into HTML.",
  texts:
    "A text for a person is not written here: it goes in the texts.en.ts and the texts.es.ts of its folder, and is read with `const t = useTexts()`.",
};

/** The names a file may import: a list of what is allowed, so that what is new is refused. */
const only = (allowed, message) => ({
  regex: `^(?!(?:${allowed.join("|")}))`,
  message,
});

const inside = "\\./";
const lib = "#lib/";
const i18n = "#i18n$";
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

/** A text with a letter that is written there: "Save", `Delete ${name}`, also in a choice or in a sum. */
const letter = "/\\p{L}/u";
const text = `:matches(Literal[value=${letter}], TemplateLiteral:has(TemplateElement[value.raw=${letter}]))`;
const written = (place) =>
  ["", " > ConditionalExpression", " > LogicalExpression", " > BinaryExpression[operator='+']"].map(
    (between) => `${place}${between} > ${text}`,
  );
/** The properties that carry a text for a person, by what they are called in every component. */
const carriers =
  "/^(aria-(label|description|roledescription|valuetext)|(.*[a-z])?([lL]abel|[tT]itle|[dD]escription|[cC]aption)|hint|error|detail|placeholder|alt|what)$/";

const syntax = {
  texts: [
    `JSXText[value=${letter}]`,
    ...written(":matches(JSXElement, JSXFragment) > JSXExpressionContainer"),
    `JSXAttribute[name.name=${carriers}] > ${text}`,
    ...written(`JSXAttribute[name.name=${carriers}] > JSXExpressionContainer`),
    ...written(`Property[key.name=${carriers}]`),
    // Whatever the property is called, two words are a text.
    "JSXAttribute > Literal[value=/\\p{L}{2,}\\s+\\p{L}{2,}/u]",
  ].map((selector) => ({ selector, message: refusals.texts })),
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
  imports: [inside, "\\.\\./(?!\\.\\.)", i18n, lib, react, router],
  message: refusals.importsUi,
};
const api = { imports: [inside, lib, react], message: refusals.importsApi };
const helpers = { imports: [inside], message: refusals.importsLib };
const languages = { imports: [inside, lib, react], message: refusals.importsI18n };
const feature = {
  routerNames: routerHooks,
  imports: [inside, "#ui$", "#api$", i18n, lib, react, router],
  message: refusals.importsFeature,
};
const app = {
  routerNames: routerOfApp,
  imports: [
    inside,
    "#ui$",
    "#api$",
    i18n,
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
    imports: [inside, i18n, lib, react],
    may: ["html", "css", "dynamicImport"],
  }),
  // An entry of the gallery shows how a screen uses the component: with the rules of a screen. The gallery
  // is in English, because it is for whoever writes the console.
  folder({ ...ui, files: ["src/ui/**/*.gallery.tsx"], may: ["texts"] }),
  folder({
    ...ui,
    files: ["src/ui/Example.tsx"],
    imports: [inside, react],
    may: ["html", "css", "texts"],
  }),
  // Some tests read the style sheets as texts.
  withTests(ui, "ui", ["html", "css", "storage", "dynamicImport", "texts"]),

  folder({ ...api, files: ["src/api/**/*.{ts,tsx}"], may: ["fetch", "texts"] }),
  folder({
    ...api,
    files: ["src/api/queries.ts", "src/api/session.ts", "src/api/ApiProvider.tsx"],
    imports: [...api.imports, query],
  }),
  withTests({ ...api, imports: [...api.imports, query] }, "api", ["fetch", "texts"]),

  folder({ ...helpers, files: ["src/lib/**/*.{ts,tsx}"] }),
  // The only thing that is kept in the browser.
  folder({ ...helpers, files: ["src/lib/kept.ts"], may: ["storage"] }),
  withTests(helpers, "lib", ["storage", "texts"]),

  folder({ ...languages, files: ["src/i18n/**/*.{ts,tsx}"], may: ["texts"] }),
  // One looks for the texts that nothing uses, in every file.
  withTests(languages, "i18n", ["storage", "dynamicImport", "texts"]),

  folder({ ...feature, files: ["src/features/**/*.{ts,tsx}"] }),
  folder({
    ...feature,
    files: ["src/features/gallery/**/*.{ts,tsx}"],
    imports: [...feature.imports, "#ui/gallery$"],
    may: ["texts"],
  }),
  withTests(feature, "features", ["texts"]),

  folder({ ...app, files: ["src/app/**/*.{ts,tsx}"] }),
  // The only import(): the gallery, in the development build.
  folder({ ...app, files: ["src/app/routes.tsx"], may: ["dynamicImport"] }),
  withTests({ ...app, routerNames: [...routerOfApp, "createMemoryRouter"] }, "app", [
    "storage",
    "texts",
  ]),

  // The texts themselves, wherever they are.
  folder({
    files: ["src/**/texts.??.ts"],
    imports: ["\\./texts\\.en$", "\\./formats$", i18n],
    message: refusals.importsTexts,
    may: ["texts"],
  }),
];

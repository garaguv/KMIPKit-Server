import type { RouteObject } from "react-router";

import { NotFound } from "./NotFound";
import { ScreenFailed } from "./ScreenFailed";
import { screens } from "./screens";
import { Shell } from "./Shell";

/** The routes of the page: a screen that breaks leaves what is around it standing. */
export const routes: RouteObject[] = [
  {
    Component: Shell,
    ErrorBoundary: ScreenFailed,
    children: [
      {
        ErrorBoundary: ScreenFailed,
        children: [
          ...screens.flatMap(({ to, screen, inner = [] }) => [
            { path: to, Component: screen },
            ...inner.map((page) => ({ path: page.path, Component: page.screen })),
          ]),
          ...(import.meta.env.DEV
            ? [
                {
                  path: "/components",
                  lazy: async () => ({
                    Component: (await import("#features/gallery")).GalleryScreen,
                  }),
                },
              ]
            : []),
          { path: "*", Component: NotFound },
        ],
      },
    ],
  },
];

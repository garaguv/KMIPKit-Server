import type { ReactNode } from "react";

export { Example } from "./Example";

/** One way of using a component, drawn in the gallery and looked at by axe in `gallery.test.tsx`. */
export interface GallerySample {
  /** What is seen: a variant or a state. */
  title: string;
  /** It is a whole page, as high as the window: it is drawn in a frame. */
  page?: boolean;
  /** Draws it. It may use hooks, as any component. */
  show: () => ReactNode;
}

/** What `Name.gallery.tsx` exports as `gallery`. */
export interface GalleryEntry {
  /** The name of the component, as `#ui` gives it. */
  component: string;
  /** When to use it, and when to use another. */
  about: string;
  samples: GallerySample[];
}

/** Every entry of the gallery, by the name of the component. For the development build and the tests. */
export const entries: GalleryEntry[] = Object.values(
  import.meta.glob<GalleryEntry>("./*/*.gallery.tsx", { eager: true, import: "gallery" }),
).sort((one, other) => one.component.localeCompare(other.component));

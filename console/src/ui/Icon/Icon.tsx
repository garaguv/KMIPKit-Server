import { classes } from "../classes";
import styles from "./Icon.module.css";

/*
 * Each icon is one line drawn in a square of 16, with the pen of the module. To add one, draw it here:
 * no package and no file of icons. In alphabetical order.
 */
const drawings = {
  "arrow-down": "M8 2.5v11M3.5 9L8 13.5L12.5 9",
  "arrow-up": "M8 13.5v-11M3.5 7L8 2.5L12.5 7",
  audit: "M6.5 4H14M6.5 8H14M6.5 12H14M2 4l.8.8L4.3 3.2M2 8l.8.8L4.3 7.2M2 12l.8.8L4.3 11.2",
  backend:
    "M4.5 4.5h7v7h-7zM6.5 4.5v-3M9.5 4.5v-3M6.5 14.5v-3M9.5 14.5v-3M4.5 6.5h-3M4.5 9.5h-3M14.5 6.5h-3M14.5 9.5h-3",
  busy: "M8 2a6 6 0 1 1-6 6",
  certificate:
    "M2 2.5h12v8H8.5M5 2.5H2v8h1M4.5 5.5h7M8 7.5h3.5M8 10.5a2.25 2.25 0 1 1-4.5 0a2.25 2.25 0 0 1 4.5 0M4.5 12.5v2l1.25-.75L7 14.5v-2",
  check: "M3 8.5L6.5 12L13 4.5",
  "chevron-down": "M3.5 6L8 10.5L12.5 6",
  "chevron-right": "M6 3.5L10.5 8L6 12.5",
  circle: "M14 8a6 6 0 1 1-12 0a6 6 0 0 1 12 0M5.5 8h5",
  clients:
    "M1.5 3.5h13v9h-13zM6.75 7a1.25 1.25 0 1 1-2.5 0a1.25 1.25 0 0 1 2.5 0M3.5 10.5c.4-1.2 3.6-1.2 4 0M10 6.5h2.5M10 9.5h2.5",
  close: "M3.5 3.5l9 9M12.5 3.5l-9 9",
  comparison: "M2 5.5h11M10.5 3L13 5.5L10.5 8M14 10.5H3M5.5 8L3 10.5L5.5 13",
  components:
    "M8 1.5l2.75 2.75L8 7L5.25 4.25zM8 9l2.75 2.75L8 14.5l-2.75-2.75zM1.5 8l2.75-2.75L7 8l-2.75 2.75zM9 8l2.75-2.75L14.5 8l-2.75 2.75z",
  configuration:
    "M2 4.5h6M11.5 4.5H14M2 11.5h2.5M8 11.5h6M11.5 4.5a1.75 1.75 0 1 1-3.5 0a1.75 1.75 0 0 1 3.5 0M8 11.5a1.75 1.75 0 1 1-3.5 0a1.75 1.75 0 0 1 3.5 0",
  copy: "M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3",
  danger: "M5.5 2h5L14 5.5v5L10.5 14h-5L2 10.5v-5zM6 6l4 4M10 6l-4 4",
  download: "M8 2.5v8M4.5 7L8 10.5L11.5 7M2.5 13.5h11",
  info: "M14 8a6 6 0 1 1-12 0a6 6 0 0 1 12 0M8 7.25v3.5M8 5h.01",
  journal:
    "M3 12V4a1.5 1.5 0 0 1 1.5-1.5H13v11H4.5A1.5 1.5 0 0 1 3 12a1.5 1.5 0 0 1 1.5-1.5H13M6 5.5h4",
  kmip: "M1.5 2.5h13v11h-13zM4.5 5.5L7 8L4.5 10.5M8.5 10.5h3",
  "key-pair":
    "M7 11a2.5 2.5 0 1 1-5 0a2.5 2.5 0 0 1 5 0M6.3 9.3l6.2-6.2M10.5 5l1.75 1.75M12.5 3.1l1.4 1.4M9 11h5M11.5 8.5v5",
  lock: "M3.5 7.5h9v6h-9zM5.5 7.5V5a2.5 2.5 0 0 1 5 0v2.5",
  menu: "M2 4h12M2 8h12M2 12h12",
  metrics: "M2 2v12h12M4.5 10.5L7.5 7l2 2l4-4.5",
  minus: "M3 8h10",
  moon: "M13.5 9.6A5.75 5.75 0 1 1 6.4 2.5a4.5 4.5 0 0 0 7.1 7.1z",
  more: "M3.5 8h.01M8 8h.01M12.5 8h.01",
  nodes: "M2.5 2.5h11v4.5h-11zM2.5 9h11v4.5h-11zM5 4.75h.01M5 11.25h.01M8 4.75h3M8 11.25h3",
  objects: "M8.5 10.5a3 3 0 1 1-6 0a3 3 0 0 1 6 0M7.6 8.4l5.9-5.9M11 5l2 2",
  opaque: "M8 1.5l5.5 3.25v6.5L8 14.5l-5.5-3.25v-6.5zM2.5 4.75L8 8l5.5-3.25M8 8v6.5",
  overview: "M2.5 2.5h4.5v4.5h-4.5zM9 2.5h4.5v4.5h-4.5zM2.5 9h4.5v4.5h-4.5zM9 9h4.5v4.5h-4.5z",
  password: "M1.5 4.5h13v7h-13zM4.5 8h.01M7 8h.01M9.5 8h.01M12 6.5v3",
  pause: "M5.5 3v10M10.5 3v10",
  play: "M5 3l7.5 5L5 13z",
  plus: "M8 3v10M3 8h10",
  public:
    "M14 8a6 6 0 1 1-12 0a6 6 0 0 1 12 0M2 8h12M8 2c3.5 3.5 3.5 8.5 0 12M8 2c-3.5 3.5-3.5 8.5 0 12",
  refresh: "M13.5 8a5.5 5.5 0 1 1-1.6-3.9l1.6 1.4M13.5 2v3.5H10",
  screen: "M2 2.5h12v8.5H2zM8 11v2.5M5 13.5h6",
  search: "M11.5 7a4.5 4.5 0 1 1-9 0a4.5 4.5 0 0 1 9 0M10.3 10.3L14 14",
  "sign-out": "M6.5 2.5h-4v11h4M6 8h8M11 5l3 3l-3 3",
  success: "M14 8a6 6 0 1 1-12 0a6 6 0 0 1 12 0M5.25 8.25l2 2l3.5-4",
  sun: "M10.75 8a2.75 2.75 0 1 1-5.5 0a2.75 2.75 0 0 1 5.5 0M8 1.25v1.5M8 13.25v1.5M1.25 8h1.5M13.25 8h1.5M3.25 3.25l1 1M11.75 11.75l1 1M3.25 12.75l1-1M11.75 4.25l1-1",
  warning: "M8 2l6.5 11.5h-13zM8 6.5v3.25M8 11.6h.01",
} as const;

export type IconName = keyof typeof drawings;

/** Every icon there is, for the gallery. */
export const iconNames = Object.keys(drawings) as IconName[];

export interface IconProps {
  name: IconName;
  /** What a screen reader says of it. Without it the icon is decoration: the text beside it says it. */
  label?: string | undefined;
  size?: "medium" | "large" | undefined;
  /** It turns, while something is being done. */
  turning?: boolean | undefined;
}

/** A small drawing, of the colour of the text beside it. */
export function Icon({ name, label, size = "medium", turning = false }: IconProps) {
  return (
    <svg
      viewBox="0 0 16 16"
      className={classes(styles.icon, styles[size], turning && styles.turning)}
      {...(label === undefined ? { "aria-hidden": true } : { role: "img", "aria-label": label })}
    >
      <path d={drawings[name]} />
    </svg>
  );
}

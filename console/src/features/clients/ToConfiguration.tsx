import { Link } from "#ui";

import { useTexts } from "./texts";

interface ToConfigurationProps {
  /** The setting, by its place in the file or, if it is of a client, by its id: `clients[].operations`. */
  setting: string;
  /** The name of the client that it is of. */
  client?: string;
  /** What it is, as the screen calls it. */
  what: string;
}

/** Nothing is changed in these screens: a client is what the configuration file says of it. */
export function ToConfiguration({ setting, client, what }: ToConfigurationProps) {
  const t = useTexts();
  const of = client === undefined ? "" : `&name=${encodeURIComponent(client)}`;
  return (
    <Link to={`/configuration?setting=${encodeURIComponent(setting)}${of}`}>
      {t.inConfiguration(what)}
    </Link>
  );
}

import type { ComponentType } from "react";

import { AuditScreen } from "#features/audit";
import { BackendScreen } from "#features/backend";
import { ClientsScreen } from "#features/clients";
import { ComparisonScreen } from "#features/comparison";
import { ConfigurationScreen } from "#features/configuration";
import { JournalScreen } from "#features/journal";
import { MetricsScreen } from "#features/metrics";
import { NodesScreen } from "#features/nodes";
import { ObjectsScreen } from "#features/objects";
import { OverviewScreen } from "#features/overview";
import type { NavItem } from "#ui";

export interface ScreenEntry extends NavItem {
  screen: ComponentType;
  /** The pages one goes to from the screen and not from the navigation: `{ path: "/objects/:id", … }`. */
  inner?: { path: `/${string}`; screen: ComponentType }[];
}

/** Every screen, in the order of the navigation, which is made from this list. So are the routes. */
export const screens: ScreenEntry[] = [
  { label: "Overview", icon: "overview", to: "/", screen: OverviewScreen },
  { label: "Objects", icon: "objects", to: "/objects", screen: ObjectsScreen },
  { label: "Clients", icon: "clients", to: "/clients", screen: ClientsScreen },
  { label: "Audit trail", icon: "audit", to: "/audit", screen: AuditScreen },
  { label: "Journal", icon: "journal", to: "/journal", screen: JournalScreen },
  { label: "Comparison", icon: "comparison", to: "/comparison", screen: ComparisonScreen },
  { label: "Backend", icon: "backend", to: "/backend", screen: BackendScreen },
  { label: "Nodes", icon: "nodes", to: "/nodes", screen: NodesScreen },
  { label: "Metrics", icon: "metrics", to: "/metrics", screen: MetricsScreen },
  {
    label: "Configuration",
    icon: "configuration",
    to: "/configuration",
    screen: ConfigurationScreen,
  },
];

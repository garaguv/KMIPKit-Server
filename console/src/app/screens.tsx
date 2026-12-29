import type { ComponentType } from "react";

import { AuditScreen } from "#features/audit";
import { BackendScreen } from "#features/backend";
import { ClientScreen, ClientsScreen } from "#features/clients";
import { ComparisonScreen } from "#features/comparison";
import { ConfigurationScreen } from "#features/configuration";
import { JournalScreen } from "#features/journal";
import {
  CreateKeyScreen,
  CreatePairScreen,
  FindScreen,
  KmipScreen,
  OperationScreen,
  OperationsScreen,
  RegisterScreen,
  UseScreen,
} from "#features/kmip";
import { MetricsScreen } from "#features/metrics";
import { NodesScreen } from "#features/nodes";
import { ObjectScreen, ObjectsScreen } from "#features/objects";
import { OverviewScreen } from "#features/overview";
import type { NavItem } from "#ui";

import type { en } from "./texts.en";

export interface ScreenEntry extends Omit<NavItem, "label" | "group"> {
  /** Its text in the navigation is that of `screens` in the texts of this folder. */
  name: keyof typeof en.screens;
  /** What it is of. Its title is that of `groups` in the texts of this folder, and those of a group go together. */
  group?: keyof typeof en.groups;
  screen: ComponentType;
  /** The pages one goes to from the screen and not from the navigation: `{ path: "/objects/:id", … }`. */
  inner?: { path: `/${string}`; screen: ComponentType }[];
}

/** Every screen, in the order of the navigation, which is made from this list. So are the routes. */
export const screens: ScreenEntry[] = [
  { name: "overview", icon: "overview", to: "/", screen: OverviewScreen },
  {
    name: "objects",
    group: "keys",
    icon: "objects",
    to: "/objects",
    screen: ObjectsScreen,
    inner: [{ path: "/objects/:id", screen: ObjectScreen }],
  },
  {
    name: "kmip",
    group: "keys",
    icon: "kmip",
    to: "/kmip",
    screen: KmipScreen,
    inner: [
      { path: "/kmip/create", screen: CreateKeyScreen },
      { path: "/kmip/create-pair", screen: CreatePairScreen },
      { path: "/kmip/register", screen: RegisterScreen },
      { path: "/kmip/find", screen: FindScreen },
      { path: "/kmip/use/:operation", screen: UseScreen },
      { path: "/kmip/operations", screen: OperationsScreen },
      { path: "/kmip/operations/:operation", screen: OperationScreen },
    ],
  },
  {
    name: "clients",
    group: "access",
    icon: "clients",
    to: "/clients",
    screen: ClientsScreen,
    inner: [{ path: "/clients/:name", screen: ClientScreen }],
  },
  { name: "audit", group: "access", icon: "audit", to: "/audit", screen: AuditScreen },
  { name: "backend", group: "backend", icon: "backend", to: "/backend", screen: BackendScreen },
  {
    name: "comparison",
    group: "backend",
    icon: "comparison",
    to: "/comparison",
    screen: ComparisonScreen,
  },
  { name: "journal", group: "backend", icon: "journal", to: "/journal", screen: JournalScreen },
  { name: "nodes", group: "server", icon: "nodes", to: "/nodes", screen: NodesScreen },
  { name: "metrics", group: "server", icon: "metrics", to: "/metrics", screen: MetricsScreen },
  {
    name: "configuration",
    group: "server",
    icon: "configuration",
    to: "/configuration",
    screen: ConfigurationScreen,
  },
];

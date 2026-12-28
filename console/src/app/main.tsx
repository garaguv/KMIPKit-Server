import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter } from "react-router";

import { App } from "./App";
import { routes } from "./routes";

const root = document.getElementById("root");
if (root === null) throw new Error("index.html has no place for the page.");
createRoot(root).render(
  <StrictMode>
    <App router={createBrowserRouter(routes)} />
  </StrictMode>,
);

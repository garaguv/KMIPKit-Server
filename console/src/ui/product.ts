import { createContext } from "react";

/** The name the server gives itself. AppShell and PlainPage put it, and it goes in the title of the window. */
export const ProductContext = createContext("");

/** Whether what is drawn is the page, and names the window. An example of the gallery is not. */
export const WindowTitleContext = createContext(true);

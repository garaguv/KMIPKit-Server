// src/api/example.ts breaks nothing
import { useAnswer } from "./queries";

export const useExample = () => useAnswer("listNodes", {});

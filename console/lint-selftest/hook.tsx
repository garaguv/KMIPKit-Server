// src/features/example/Example.tsx breaks react-hooks/rules-of-hooks
import { useId } from "react";

export function useExample(shown: boolean) {
  return shown ? useId() : null;
}

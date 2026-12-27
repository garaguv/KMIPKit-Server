// src/features/example/Example.tsx breaks no-restricted-syntax: texts
import { useToast } from "#ui";

export function useExample() {
  const toast = useToast();
  return (why: string) => {
    toast({ tone: "danger", title: "It failed: " + why });
  };
}

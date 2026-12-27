// src/features/example/texts.en.ts breaks no-restricted-imports: importsTexts
import { useSession } from "#api";

export const en = { title: "Example", example: useSession };

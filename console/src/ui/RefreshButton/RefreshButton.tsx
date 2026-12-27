import { Button } from "../Button/Button";
import type { Answer } from "../DataView/DataView";

export interface RefreshButtonProps {
  /** What the hook of #api gave: the same as the DataView of what it brings again. */
  answer: Pick<Answer<unknown>, "isFetching" | "refetch">;
}

/** Asks for the data of a view again. The page never does it by itself: each question is written in the audit trail. */
export function RefreshButton({ answer }: RefreshButtonProps) {
  return (
    <Button
      label="Refresh"
      icon="refresh"
      busy={answer.isFetching}
      onPress={() => {
        answer.refetch();
      }}
    />
  );
}

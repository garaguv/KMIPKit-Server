import type { ReactNode } from "react";

import { type Failure, useFailureText } from "#i18n";

import { Alert } from "../Alert/Alert";
import { EmptyState, type EmptyStateProps } from "../EmptyState/EmptyState";
import { ErrorState } from "../ErrorState/ErrorState";
import { RefreshButton } from "../RefreshButton/RefreshButton";
import { Skeleton, type SkeletonProps } from "../Skeleton/Skeleton";
import { Text } from "../Text/Text";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";

/** What DataView looks at in what a hook of #api gives, which is the result of a query. */
export interface Answer<Data> {
  data: Data | undefined;
  error: Failure | null;
  isFetching: boolean;
  refetch: () => unknown;
}

export interface DataViewProps<Data> {
  /** What the hook of #api gave, whole. */
  answer: Answer<Data>;
  /** What is being shown, with its article, to say it when it is not: "the objects". */
  what: string;
  /** What will be here, while it comes. */
  skeleton?: SkeletonProps["shape"];
  /** When there is nothing to show, and what is said then. `never` for what always has something. */
  empty: (EmptyStateProps & { when: (data: Data) => boolean }) | "never";
  /** Draws the data. */
  children: (data: Data) => ReactNode;
}

/** The one way of showing what the server gives: it is coming, it failed, there is none, or it is here. */
export function DataView<Data>({
  answer,
  what,
  skeleton = "text",
  empty,
  children,
}: DataViewProps<Data>) {
  const t = useTexts();
  const say = useFailureText();
  const { data, error, isFetching } = answer;

  if (data === undefined) {
    if (error !== null) {
      return (
        <ErrorState
          title={t.dataView.failed(what)}
          error={error}
          busy={isFetching}
          onRetry={() => {
            answer.refetch();
          }}
        />
      );
    }
    return (
      <div role="status">
        <VisuallyHidden>{t.dataView.loading(what)}</VisuallyHidden>
        <Skeleton shape={skeleton} />
      </div>
    );
  }

  const view =
    empty !== "never" && empty.when(data) ? (
      <EmptyState title={empty.title} description={empty.description} actions={empty.actions} />
    ) : (
      children(data)
    );
  // The view is always the second of the two: if its place changed it would be drawn from nothing, and what somebody
  // was writing in it would be lost.
  return (
    <>
      {/* What was here is still worth more than nothing, if one knows that it is old. */}
      {error !== null && (
        <Alert
          tone="warning"
          title={t.dataView.old(what)}
          announce
          actions={<RefreshButton answer={answer} />}
        >
          <Text>{say(error).text}</Text>
        </Alert>
      )}
      {view}
    </>
  );
}

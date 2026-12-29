import { useEffect, useMemo, useRef, useState } from "react";

import arrival from "../arrived.module.css";
import { ConfirmDialog } from "../ConfirmDialog/ConfirmDialog";
import { useTexts } from "../texts";
import { FindingList } from "./FindingList";
import { errorsOf, type Finding, FormContext, goTo, isIn, type Question } from "./findings";
import styles from "./Form.module.css";
import { LeaveGuard } from "./LeaveGuard";
import { PlainForm, type PlainFormProps } from "./PlainForm";

export interface FormProps extends PlainFormProps {
  /**
   * What the server found wrong, as it says it: at the control that has its `path`, and all together at the
   * top. That of a call which fails in `onSubmit` is put with nothing to do.
   */
  errors?: readonly Finding[] | undefined;
  /** What the server would say and go on, at the top. */
  warnings?: readonly Finding[] | undefined;
  /** There is something that is not saved: it is asked before going to another page. */
  changed?: boolean | undefined;
}

const none: readonly Finding[] = [];

/** Controls that are sent together, with the button or with Enter. */
export function Form({
  errors = none,
  warnings = none,
  changed = false,
  onSubmit,
  children,
  ...rest
}: FormProps) {
  const t = useTexts();
  const around = useRef<HTMLDivElement>(null);
  const summary = useRef<HTMLDivElement>(null);
  const sending = useRef(false);
  const [refused, setRefused] = useState(none);
  const [forgotten, setForgotten] = useState(none);
  const [question, setQuestion] = useState<Question>();
  const sure = useRef(false);

  const wrong = useMemo(
    () =>
      [...errors, ...refused].filter(
        (it, at, all) =>
          !forgotten.includes(it) &&
          // What was found before it was sent, and is found again.
          all.findIndex(({ path, why }) => path === it.path && why === it.why) === at,
      ),
    [errors, refused, forgotten],
  );
  const context = useMemo(
    () => ({
      errors: wrong,
      forget: (path: string) => {
        const gone = wrong.filter((it) => it.path !== null && isIn(it.path, path));
        if (gone.length > 0) setForgotten((before) => [...before, ...gone]);
      },
      ask: (asked: Question) => {
        sure.current = false;
        setQuestion(asked);
      },
    }),
    [wrong],
  );

  // Whoever sent it is at the end of the form, and what is wrong is said at the top. By what it says, because
  // a screen may make the same list each time it is drawn.
  const said = JSON.stringify([...errors, ...refused]);
  const saidBefore = useRef(said);
  useEffect(() => {
    if (saidBefore.current !== said) summary.current?.focus();
    saidBefore.current = said;
  }, [said]);

  async function send() {
    sending.current = true;
    setRefused(none);
    try {
      await onSubmit();
    } catch (error) {
      setRefused(errorsOf(error));
      throw error;
    } finally {
      sending.current = false;
    }
  }

  const go = (path: string) => {
    if (around.current !== null) goTo(around.current, path);
  };

  return (
    <>
      <div ref={around} className={styles.form}>
        {wrong.length > 0 && (
          <div ref={summary} tabIndex={-1} className={arrival.arrived}>
            <FindingList
              tone="danger"
              title={t.form.errors(wrong.length)}
              findings={wrong}
              onGo={go}
            />
          </div>
        )}
        {warnings.length > 0 && (
          <FindingList
            tone="warning"
            title={t.form.warnings(warnings.length)}
            findings={warnings}
            onGo={go}
          />
        )}
        <FormContext value={context}>
          <PlainForm onSubmit={send} {...rest}>
            {children}
          </PlainForm>
        </FormContext>
      </div>
      {changed && <LeaveGuard sending={sending} />}
      {/* Outside of the <form>, because it has one. */}
      {question !== undefined && (
        <ConfirmDialog
          open
          title={question.title}
          confirmLabel={question.confirmLabel}
          onConfirm={() => {
            sure.current = true;
          }}
          onClose={() => {
            setQuestion(undefined);
            if (sure.current) question.onConfirm();
          }}
        >
          {question.children}
        </ConfirmDialog>
      )}
    </>
  );
}

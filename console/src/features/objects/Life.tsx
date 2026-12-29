import { useNamed } from "#i18n";
import { cut, visible } from "#lib/visible";
import { Lifecycle, type LifecycleStep } from "#ui";

import { lifeOf, type Step } from "./steps";
import { attribute, type ObjectDetail } from "./operations";
import { useTexts } from "./texts";

const stateOf = {
  active: "Active",
  deactivated: "Deactivated",
  compromised: "Compromised",
  destroyed: "Destroyed",
} as const satisfies Partial<Record<Step, string>>;

/** The life of the object on a rail, with the dates that its attributes have. */
export function Life({ object }: { object: ObjectDetail }) {
  const t = useTexts();
  const named = useNamed();
  const { steps, now } = lifeOf(object);
  const isBad = object.state === "Compromised" || object.state === "DestroyedCompromised";
  // The two dates between which an active key does each of its halves.
  const dates = (["ProcessStartDate", "ProtectStopDate"] as const).flatMap((tag) => {
    const at = attribute(object, tag);
    return typeof at === "string" ? { label: t.life[tag], at } : [];
  });
  return (
    <Lifecycle
      label={t.life.of(cut(visible(object.names[0] ?? object.id)))}
      now={now}
      items={steps.map(({ step, at }): LifecycleStep => ({
        label: step === "made" ? t.made : named("state", stateOf[step], stateOf[step]),
        at,
        dates: step === "active" ? dates : undefined,
        tone: isBad ? "danger" : undefined,
      }))}
    />
  );
}

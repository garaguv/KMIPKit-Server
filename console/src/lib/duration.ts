const inUnit = (unit: "second" | "minute" | "hour") =>
  new Intl.NumberFormat("en", {
    style: "unit",
    unit,
    unitDisplay: "long",
    maximumFractionDigits: 0,
  });
const [seconds, minutes, hours] = [inUnit("second"), inUnit("minute"), inUnit("hour")];

/** How long something takes, in the one unit that says it best: "45 seconds", "2 minutes", "8 hours". */
export function duration(length: number): string {
  if (length < 90) return seconds.format(length);
  if (length < 90 * 60) return minutes.format(length / 60);
  return hours.format(length / 3600);
}

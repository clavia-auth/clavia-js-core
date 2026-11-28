/**
 * The time, as the SDK reads it: a port, so a test can move it instead of waiting.
 *
 * @example
 * ```ts
 * let now = Date.parse("2026-11-28T12:00:00Z");
 * const clock: Clock = { now: () => now };
 * now += 60_000; // a minute later
 * ```
 */
export interface Clock {
  /** Milliseconds since the Unix epoch, as `Date.now()`. */
  now(): number;
}

/** The system clock. */
export const systemClock: Clock = { now: () => Date.now() };

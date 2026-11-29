// The types of conformance/compare.mjs, for its unit test.

export type BaselineEntry = string | { readonly result: string; readonly reason?: string };
export type Baseline = Readonly<Record<string, BaselineEntry>>;
export type Failures = Readonly<Record<string, readonly string[]>>;

export interface Difference {
  readonly name: string;
  readonly expected: string;
  readonly actual: string;
  readonly why: string;
}

export function expectation(entry: BaselineEntry | undefined): { result: string | undefined; reason: string | null };
export function meets(
  entry: BaselineEntry | undefined,
  result: string | undefined,
  failures?: readonly string[],
): boolean;
export function differences(
  baseline: Baseline,
  results: Readonly<Record<string, string>>,
  failures?: Failures,
): Difference[];
export function nextBaseline(
  baseline: Baseline,
  results: Readonly<Record<string, string>>,
  failures?: Failures,
): Record<string, BaselineEntry>;

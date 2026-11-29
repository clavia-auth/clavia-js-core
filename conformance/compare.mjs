// The comparison of a run with conformance/baseline.json, apart from the harness so it is tested without the suite
// (test/conformance/compare.test.ts).
//
// A baseline entry is the outcome a module must have ("PASSED", "SKIPPED", "FAILED"…), or, for a failure accepted
// with its reason, `{ "result": "FAILED", "reason": "…" }`: the module must then fail, and every failure the suite
// logged for it must carry that reason. A bare "FAILED" would also hide a later failure of another kind; a pinned
// one does not (conformance/README.md, *Accepted failures*).

const ORDER = ["PASSED", "REVIEW", "WARNING", "SKIPPED", "FAILED"];
const rank = (outcome) => (ORDER.includes(outcome) ? ORDER.indexOf(outcome) : ORDER.length);

/** The outcome a baseline entry asks for, and the reason it pins (or null). */
export function expectation(entry) {
  if (entry !== null && typeof entry === "object") {
    return { result: String(entry.result), reason: typeof entry.reason === "string" ? entry.reason : null };
  }

  return { result: entry === undefined ? undefined : String(entry), reason: null };
}

/** Whether a module's outcome and failures meet its baseline entry. */
export function meets(entry, result, failures = []) {
  const expected = expectation(entry);
  if (expected.result !== result) {
    return false;
  }
  if (expected.reason === null) {
    return true;
  }

  return failures.length > 0 && failures.every((failure) => failure.includes(expected.reason));
}

/**
 * The modules whose outcome differs from the baseline, each as a row of the report: a pinned failure that now
 * fails for another reason is a difference too.
 */
export function differences(baseline, results, failures = {}) {
  return [...new Set([...Object.keys(baseline), ...Object.keys(results)])]
    .sort()
    .filter((name) => !meets(baseline[name], results[name], failures[name]))
    .map((name) => {
      const expected = expectation(baseline[name]);
      const actual = results[name];
      const why =
        expected.result === undefined
          ? "new module"
          : actual === undefined
            ? "module gone"
            : actual === expected.result
              ? "fails for another reason than the one accepted"
              : rank(actual) > rank(expected.result)
                ? "regression"
                : "now better: the baseline is stale";
      const shown = expected.reason === null ? (expected.result ?? "—") : `${expected.result} (${expected.reason})`;
      const got =
        actual === undefined
          ? "—"
          : actual === "FAILED" && (failures[name] ?? []).length > 0
            ? `FAILED (${(failures[name] ?? []).join("; ")})`
            : actual;

      return { name, expected: shown, actual: got, why };
    });
}

/**
 * The baseline to record from a run: each module's outcome, keeping a pinned reason the current baseline has when
 * the module still fails for it.
 */
export function nextBaseline(baseline, results, failures = {}) {
  return Object.fromEntries(
    Object.keys(results)
      .sort((a, b) => a.localeCompare(b))
      .map((name) => {
        const entry = baseline[name];
        const pinned = expectation(entry).reason !== null && meets(entry, results[name], failures[name]);

        return [name, pinned ? entry : results[name]];
      }),
  );
}

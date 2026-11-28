// What the generated operations call (generated/operations.ts): the answer of a successful call, read as
// the contract says. A refusal never reaches here: the transport (client.ts) throws it as a ManagementError.

import { ManagementError, unreachable } from "./error.js";

/** What every operation takes last. */
export interface CallOptions {
  /** Aborts the call; the promise then rejects with a {@link ManagementError} whose `status` is `null`. */
  readonly signal?: AbortSignal | undefined;
}

/** A body the API takes as bytes or text in one content type (an `application/x-ndjson` import). */
export type BinaryBody = Blob | ArrayBuffer | Uint8Array | string;

type Answer<T> = Promise<{ data?: T; error?: unknown; response: Response }>;

/** A JSON answer. */
export async function json<T>(answer: Answer<T>): Promise<T> {
  const { data } = await settle(answer);
  if (data === undefined) {
    throw new ManagementError({ status: null, title: "The Management API answered with no body" });
  }

  return data;
}

/** An answer with no body (`204`, or a `202` that says nothing). */
export async function empty(answer: Answer<unknown>): Promise<void> {
  await settle(answer);
}

/** An answer whose body is bytes (a logo, an export): read it with `.text()`, `.arrayBuffer()` or `.stream()`. */
export async function blob(answer: Answer<unknown>): Promise<Blob> {
  const { data } = await settle(answer);
  if (!(data instanceof Blob)) {
    throw new ManagementError({ status: null, title: "The Management API answered with no body" });
  }

  return data;
}

/** A body sent as it is: bytes, or text in the operation's content type. */
export function passThrough(body: unknown): BodyInit {
  return body as BodyInit;
}

async function settle<T>(answer: Answer<T>): Promise<{ data?: T }> {
  try {
    return await answer;
  } catch (cause) {
    throw unreachable(cause);
  }
}

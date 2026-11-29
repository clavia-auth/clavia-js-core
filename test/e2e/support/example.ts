// The example application of examples/core, started as its own process, as it would run.

import { type ChildProcess, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { createServer, type AddressInfo } from "node:net";

export interface Example {
  readonly url: string;
  readonly process: ChildProcess;
}

/** A port nothing listens on, on every interface. */
export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => {
        resolve(port);
      });
    });
  });
}

/**
 * An example, as its own process: `node examples/core/server.ts` by default, `examples/api/server.ts` for the API,
 * ready once it says it listens.
 */
export function startExample(
  env: Record<string, string>,
  port: number,
  url: string,
  script = "examples/core/server.ts",
): Promise<Example> {
  const child = spawn(process.execPath, [script], {
    env: { ...process.env, ...env, PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`The example did not start:\n${output}`));
    }, 20_000);
    const read = (chunk: Buffer) => {
      output += chunk.toString();
      if (output.includes("listening on")) {
        clearTimeout(timer);
        resolve({ url, process: child });
      }
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`The example exited (${String(code)}):\n${output}`));
    });
  });
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * The six-digit code an authenticator app shows for a base32 `secret` (RFC 6238 over RFC 4226 §5.3, HMAC-SHA-1 on
 * the 30-second step), as Clavia asks for it.
 */
export function totp(secret: string, at: number = Date.now()): string {
  // A base32 key is ASCII: one character, one code unit.
  const bits = Array.from(secret.replace(/[\s=]+/g, "").toUpperCase(), (character) =>
    BASE32.indexOf(character).toString(2).padStart(5, "0"),
  ).join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const digest = createHmac("sha1", key).update(counter).digest();
  const offset = (digest.at(-1) ?? 0) & 0x0f;

  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

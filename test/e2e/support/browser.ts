// A browser that reaches Clavia's stack by its names, wherever its Caddy is published.
//
// Redirects send the browser to https://auth.clavia.test, on port 443. The browser goes through a small proxy
// that sends every connection to a stack name (`*.clavia.test:443`) to CLAVIA_E2E_ADDRESS:CLAVIA_E2E_HTTPS_PORT,
// so the stack can run beside a development one on moved ports, and no /etc/hosts entry is needed. The
// application under test, on http://localhost, is reached directly. The
// browser trusts the stack's own certificate by its public key, and nothing else that is not already trusted.

import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { connect, type AddressInfo } from "node:net";

import { type Browser, chromium } from "playwright";

import { address, certificatePath, DOMAIN, httpsPort } from "./stack.js";

export interface StackBrowser {
  readonly browser: Browser;
  close(): Promise<void>;
}

export async function launchBrowser(): Promise<StackBrowser> {
  const proxy = await stackProxy();
  const proxyPort = (proxy.address() as AddressInfo).port;
  const browser = await chromium.launch({
    args: [`--ignore-certificate-errors-spki-list=${certificateKeyHash()}`],
    // Playwright proxies loopback too unless told: the application under test is reached directly.
    proxy: { server: `http://127.0.0.1:${String(proxyPort)}`, bypass: "localhost,127.0.0.1" },
  });

  return {
    browser,
    close: async () => {
      await browser.close();
      await new Promise<void>((resolve) =>
        proxy.close(() => {
          resolve();
        }),
      );
    },
  };
}

/** SHA-256 of the stack certificate's public key (SPKI), base64, as Chromium's flag takes it. */
function certificateKeyHash(): string {
  const certificate = new X509Certificate(readFileSync(certificatePath));
  const spki = certificate.publicKey.export({ type: "spki", format: "der" });

  return createHash("sha256").update(spki).digest("base64");
}

/** An HTTP proxy that tunnels `CONNECT *.clavia.test:443` to the stack, and refuses everything else. */
function stackProxy(): Promise<Server> {
  const server = createServer((_, response) => {
    response.writeHead(405).end();
  });
  server.on("connect", (request, client, head) => {
    const [host = "", port = ""] = (request.url ?? "").split(":");
    if (!(host === DOMAIN || host.endsWith(`.${DOMAIN}`)) || port !== "443") {
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n");

      return;
    }
    const upstream = connect(Number(httpsPort), address, () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    const close = () => {
      upstream.destroy();
      client.destroy();
    };
    upstream.on("error", close);
    client.on("error", close);
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve(server);
    });
  });
}

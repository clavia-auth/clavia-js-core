// The Management API client against Clavia as it is deployed: the end-to-end stack of clavia's test/e2e,
// started by its up.sh (see test/e2e/README.md). Nothing here is faked.

import { randomBytes } from "node:crypto";

import { describe, expect, it } from "vitest";

import { createManagementClient, ManagementError } from "../../src/management/index.js";
import { DOMAIN, ISSUER, machineClient, management, stackFetch } from "./support/stack.js";

const client = management();

describe("the Management API, on Clavia's stack", () => {
  const email = `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`;

  it("creates a user, and lists it", async () => {
    const created = await client.users.create({ email, name: "End To End", email_verified: true });

    expect(created.email).toBe(email);
    const page = await client.users.list({ q: email });
    expect(page.items.map((user) => user.id)).toContain(created.id);
    await expect(client.users.get(created.id)).resolves.toMatchObject({ id: created.id, email });
  });

  it("refuses a second user with the same address, as a problem document", async () => {
    const error: unknown = await client.users.create({ email }).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(ManagementError);
    expect((error as ManagementError).status).toBe(409);
    expect((error as ManagementError).title).not.toBe("");
  });

  it("refuses a body the contract does not describe, naming the field", async () => {
    const error: unknown = await client.users.create({ email: "not-an-address" }).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(ManagementError);
    expect((error as ManagementError).status).toBeGreaterThanOrEqual(400);
    expect((error as ManagementError).status).toBeLessThan(500);
    expect((error as ManagementError).errors.length + ((error as ManagementError).detail?.length ?? 0)).toBeGreaterThan(
      0,
    );
  });

  it("is called with a token the application supplies, taken here by client credentials outside the SDK", async () => {
    const { clientId, clientSecret } = machineClient();
    let asked = 0;
    const supplied = createManagementClient({
      baseUrl: `https://management.${DOMAIN}/api/v1`,
      fetch: stackFetch,
      accessToken: async () => {
        asked += 1;
        const answer = await stackFetch(`${ISSUER}/oauth2/token`, {
          method: "POST",
          headers: {
            Authorization: `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`)}`,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "client_credentials",
            audience: `https://management.${DOMAIN}/api/v1/`,
          }),
        });
        const { access_token } = (await answer.json()) as { access_token: string };

        return access_token;
      },
    });

    // Its own client, which every Clavia has: this call needs no person made first.
    const page = await supplied.clients.list({ q: clientId });

    expect(page.items.map((found) => found.client_id)).toContain(clientId);
    expect(asked).toBe(1);
    const refused: unknown = await createManagementClient({
      baseUrl: `https://management.${DOMAIN}/api/v1`,
      fetch: stackFetch,
      accessToken: () => "not-a-token",
    })
      .clients.list()
      .catch((reason: unknown) => reason);
    expect((refused as ManagementError).status).toBe(401);
  });
});

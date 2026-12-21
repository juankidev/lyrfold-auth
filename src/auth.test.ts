import { createLocalJWKSet, jwtVerify } from "jose";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createAuth, migrate } from "./auth.js";
import { loadConfig } from "./config.js";

// A real PostgreSQL, as in production. Its own schema, so the app's tables are never touched.
const DATABASE_URL =
  process.env.TEST_DATABASE_URL ?? "postgres://lyrfold:lyrfold@localhost:5433/lyrfold_test";
const SCHEMA = "auth_test";
const BASE = "http://localhost:4200";

const config = loadConfig({
  DATABASE_URL,
  BETTER_AUTH_SECRET: "test-secret-".padEnd(40, "x"),
  BETTER_AUTH_URL: BASE,
});

let pool: Pool;
let handler: (request: Request) => Promise<Response>;

function post(path: string, body: unknown, cookie?: string): Request {
  return new Request(`${BASE}/api/auth${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: BASE, ...(cookie ? { cookie } : {}) },
    body: JSON.stringify(body),
  });
}

function cookieFrom(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((entry) => entry.split(";")[0])
    .join("; ");
}

async function signUp(email: string) {
  return handler(post("/sign-up/email", { email, password: "correct horse battery", name: "Ada" }));
}

beforeAll(async () => {
  const admin = new Pool({ connectionString: DATABASE_URL });
  await admin.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
  await admin.query(`CREATE SCHEMA ${SCHEMA}`);
  await admin.end();

  pool = new Pool({ connectionString: DATABASE_URL, options: `-c search_path=${SCHEMA}` });
  const auth = createAuth(config, pool);
  await migrate(auth);
  handler = (request) => auth.handler(request);
});

afterAll(async () => {
  await pool.end();
});

describe("auth service", () => {
  it("registers a user with a uuid id", async () => {
    const response = await signUp("ada@example.com");

    expect(response.status).toBe(200);
    const body = (await response.json()) as { user: { id: string; email: string } };
    expect(body.user.email).toBe("ada@example.com");
    expect(body.user.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });

  it("rejects a second registration with the same email", async () => {
    await signUp("twice@example.com");

    const again = await signUp("twice@example.com");

    expect(again.status).toBeGreaterThanOrEqual(400);
  });

  it("rejects a wrong password", async () => {
    await signUp("grace@example.com");

    const response = await handler(
      post("/sign-in/email", { email: "grace@example.com", password: "not the password" }),
    );

    expect(response.status).toBe(401);
  });

  it("rejects a password that is too short", async () => {
    const response = await handler(
      post("/sign-up/email", { email: "short@example.com", password: "tiny", name: "Short" }),
    );

    expect(response.status).toBe(400);
  });

  it("issues a JWT for a signed-in user, verifiable with the published keys", async () => {
    const created = await signUp("linus@example.com");
    const userId = ((await created.json()) as { user: { id: string } }).user.id;
    const cookie = cookieFrom(created);

    const tokenResponse = await handler(
      new Request(`${BASE}/api/auth/token`, { headers: { cookie } }),
    );
    expect(tokenResponse.status).toBe(200);
    const { token } = (await tokenResponse.json()) as { token: string };

    const keys = await handler(new Request(`${BASE}/api/auth/jwks`));
    expect(keys.status).toBe(200);
    const jwks = (await keys.json()) as { keys: unknown[] };
    expect(jwks.keys.length).toBeGreaterThan(0);

    const { payload: claims } = await jwtVerify(token, createLocalJWKSet(jwks as never), {
      issuer: BASE,
      audience: BASE,
    });
    expect(claims.sub).toBe(userId);
    expect(claims.exp! - claims.iat!).toBeLessThanOrEqual(15 * 60);
  });

  it("does not issue a JWT without a session", async () => {
    const response = await handler(new Request(`${BASE}/api/auth/token`));

    expect(response.status).toBe(401);
  });
});

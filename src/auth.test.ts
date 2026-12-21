import { createLocalJWKSet, jwtVerify } from "jose";
import { betterAuth } from "better-auth";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { NAME_MAX, NAME_PART_MAX, SIGNATURE_MAX, createAuth, migrate } from "./auth.js";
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

interface UserBody {
  user: {
    id: string;
    name: string;
    email: string;
    firstName?: string | null;
    lastName?: string | null;
    signature?: string | null;
  };
}

async function signUpWith(email: string, extra: Record<string, unknown>) {
  return handler(
    post("/sign-up/email", { email, password: "correct horse battery", name: "Ada", ...extra }),
  );
}

async function updateUser(cookie: string, body: Record<string, unknown>) {
  return handler(post("/update-user", body, cookie));
}

async function currentUser(cookie: string): Promise<UserBody["user"]> {
  const response = await handler(
    new Request(`${BASE}/api/auth/get-session`, { headers: { cookie } }),
  );
  return ((await response.json()) as UserBody).user;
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

  it("keeps names and the signature out of the JWT", async () => {
    const created = await signUpWith("claims@example.com", {
      firstName: "Ada",
      lastName: "Lovelace",
      signature: "A. L.",
    });
    const cookie = cookieFrom(created);

    const { token } = (await (
      await handler(new Request(`${BASE}/api/auth/token`, { headers: { cookie } }))
    ).json()) as { token: string };
    const keys = await (await handler(new Request(`${BASE}/api/auth/jwks`))).json();
    const { payload } = await jwtVerify(token, createLocalJWKSet(keys as never), {
      issuer: BASE,
      audience: BASE,
    });

    expect(Object.keys(payload).sort()).toEqual(["aud", "exp", "iat", "iss", "sub"]);
  });
});

describe("profile fields", () => {
  it("accepts first name, last name and signature at sign-up", async () => {
    const response = await signUpWith("fields@example.com", {
      name: "Ada Lovelace",
      firstName: "Ada",
      lastName: "Lovelace",
      signature: "Ada L.",
    });

    expect(response.status).toBe(200);
    const { user } = (await response.json()) as UserBody;
    expect(user).toMatchObject({
      name: "Ada Lovelace",
      firstName: "Ada",
      lastName: "Lovelace",
      signature: "Ada L.",
    });
    expect(await currentUser(cookieFrom(response))).toMatchObject({ signature: "Ada L." });
  });

  it("removes the whitespace around the values", async () => {
    const response = await signUpWith("trim@example.com", {
      name: "  Ada Lovelace  ",
      firstName: "  Ada ",
      lastName: " Lovelace  ",
      signature: "  Ada L.  ",
    });

    const { user } = (await response.json()) as UserBody;
    expect(user).toMatchObject({
      name: "Ada Lovelace",
      firstName: "Ada",
      lastName: "Lovelace",
      signature: "Ada L.",
    });
  });

  it("signs up without the new fields", async () => {
    const response = await signUp("plain@example.com");

    expect(response.status).toBe(200);
    const { user } = (await response.json()) as UserBody;
    expect(user.name).toBe("Ada");
    expect(user.firstName ?? null).toBeNull();
    expect(user.signature ?? null).toBeNull();
  });

  it("refuses values that are too long", async () => {
    const tooLongPart = "a".repeat(NAME_PART_MAX + 1);
    const tooLongSignature = "s".repeat(SIGNATURE_MAX + 1);

    const first = await signUpWith("long1@example.com", { firstName: tooLongPart });
    const last = await signUpWith("long2@example.com", { lastName: tooLongPart });
    const sign = await signUpWith("long3@example.com", { signature: tooLongSignature });
    const name = await signUpWith("long4@example.com", { name: "n".repeat(NAME_MAX + 1) });
    const blank = await signUpWith("long5@example.com", { name: "   " });

    for (const response of [first, last, sign, name, blank]) {
      expect(response.status).toBe(400);
    }
  });

  it("accepts values exactly at the limit", async () => {
    const response = await signUpWith("limit@example.com", {
      name: "n".repeat(NAME_MAX),
      firstName: "a".repeat(NAME_PART_MAX),
      signature: "s".repeat(SIGNATURE_MAX),
    });

    expect(response.status).toBe(200);
  });

  it("lets a signed-in user change the signature and the names", async () => {
    const created = await signUpWith("update@example.com", { signature: "First" });
    const cookie = cookieFrom(created);

    const response = await updateUser(cookie, {
      name: "Ada Byron",
      firstName: "Ada",
      lastName: "Byron",
      signature: "  Lady B.  ",
    });

    expect(response.status).toBe(200);
    expect(await currentUser(cookie)).toMatchObject({
      name: "Ada Byron",
      firstName: "Ada",
      lastName: "Byron",
      signature: "Lady B.",
    });
  });

  it("refuses an update with a value that is too long, and keeps the old one", async () => {
    const created = await signUpWith("keep@example.com", { signature: "Keep me" });
    const cookie = cookieFrom(created);

    const long = await updateUser(cookie, { signature: "s".repeat(SIGNATURE_MAX + 1) });
    const blankName = await updateUser(cookie, { name: " " });

    expect(long.status).toBe(400);
    expect(blankName.status).toBe(400);
    expect(await currentUser(cookie)).toMatchObject({ name: "Ada", signature: "Keep me" });
  });

  it("needs a session to update", async () => {
    const response = await updateUser("", { signature: "Nobody" });

    expect(response.status).toBe(401);
  });
});

describe("people who signed up before the new fields", () => {
  const OLD_SCHEMA = "auth_test_before_fields";

  it("keep signing in after the columns are added", async () => {
    const admin = new Pool({ connectionString: DATABASE_URL });
    await admin.query(`DROP SCHEMA IF EXISTS ${OLD_SCHEMA} CASCADE`);
    await admin.query(`CREATE SCHEMA ${OLD_SCHEMA}`);
    await admin.end();
    const oldPool = new Pool({
      connectionString: DATABASE_URL,
      options: `-c search_path=${OLD_SCHEMA}`,
    });
    try {
      // The service as it was before: no additional fields.
      const before = betterAuth({
        database: oldPool,
        secret: config.secret,
        baseURL: BASE,
        trustedOrigins: [BASE],
        emailAndPassword: { enabled: true },
        advanced: { database: { generateId: "uuid" } },
      });
      await migrate(before as never);
      const created = await before.handler(
        post("/sign-up/email", { email: "old@example.com", password: "correct horse battery", name: "Old Timer" }),
      );
      expect(created.status).toBe(200);

      // The service now: the startup migration adds the columns, nullable.
      const now = createAuth(config, oldPool);
      await migrate(now);
      const columns = await oldPool.query(
        `SELECT column_name, is_nullable FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'user'
           AND column_name IN ('firstName', 'lastName', 'signature')`,
        [OLD_SCHEMA],
      );
      expect(columns.rows.map((row) => row.is_nullable)).toEqual(["YES", "YES", "YES"]);

      const signedIn = await now.handler(
        post("/sign-in/email", { email: "old@example.com", password: "correct horse battery" }),
      );
      expect(signedIn.status).toBe(200);
      const { user } = (await signedIn.json()) as UserBody;
      expect(user.name).toBe("Old Timer");
      expect(user.firstName ?? null).toBeNull();

      // And they can fill the new fields in.
      const updated = await now.handler(
        post("/update-user", { signature: "O. T." }, cookieFrom(signedIn)),
      );
      expect(updated.status).toBe(200);
    } finally {
      await oldPool.end();
    }
  });
});

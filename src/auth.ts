import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { jwt } from "better-auth/plugins";
import type { Pool } from "pg";

import type { Config } from "./config.js";

export function createAuth(config: Config, pool: Pool) {
  return betterAuth({
    database: pool,
    secret: config.secret,
    baseURL: config.baseUrl,
    trustedOrigins: config.trustedOrigins,
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
    },
    advanced: {
      // The API keeps `owner_id` as a plain uuid column, so users get uuid ids.
      database: { generateId: "uuid" },
    },
    plugins: [
      // The API (Python) does not call this service per request: it checks the token's
      // signature against the public keys published at /api/auth/jwks.
      jwt({
        jwt: {
          issuer: config.baseUrl,
          audience: config.baseUrl,
          expirationTime: config.jwtExpiration,
        },
      }),
    ],
  });
}

export type Auth = ReturnType<typeof createAuth>;

/** Creates or updates the auth tables (user, session, account, verification, jwks). */
export async function migrate(auth: Auth): Promise<void> {
  const { runMigrations } = await getMigrations(auth.options);
  await runMigrations();
}

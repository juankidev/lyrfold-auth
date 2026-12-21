import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { APIError } from "better-auth/api";
import { jwt } from "better-auth/plugins";
import type { Pool } from "pg";
import { z } from "zod";

import type { Config } from "./config.js";

/** Longest first name, last name or other short text a person can set. */
export const NAME_PART_MAX = 80;
/** Longest signature: the name that closes a poem when it is exported (can be a pen name). */
export const SIGNATURE_MAX = 120;
/** `name` is "First Last", so it fits a first and a last name and the space between them. */
export const NAME_MAX = NAME_PART_MAX * 2 + 1;

// Extra whitespace is removed before the length is checked, so " Ada " is stored as "Ada".
const namePart = z.string().trim().max(NAME_PART_MAX);
const signature = z.string().trim().max(SIGNATURE_MAX);

/** Better Auth's own `name` field cannot carry a validator, so it is checked here. */
function cleanName(name: unknown): string {
  const value = typeof name === "string" ? name.trim() : "";
  if (value.length === 0 || value.length > NAME_MAX) {
    throw APIError.from("BAD_REQUEST", {
      code: "INVALID_NAME",
      message: `Name must have between 1 and ${NAME_MAX} characters`,
    });
  }
  return value;
}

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
    user: {
      // Optional, so people who signed up before these existed keep working. Sent at sign-up
      // and changed with /update-user. They are never put in the JWT (see `definePayload`).
      additionalFields: {
        firstName: { type: "string", required: false, input: true, validator: { input: namePart } },
        lastName: { type: "string", required: false, input: true, validator: { input: namePart } },
        signature: { type: "string", required: false, input: true, validator: { input: signature } },
      },
    },
    databaseHooks: {
      user: {
        create: { before: async (user) => ({ data: { ...user, name: cleanName(user.name) } }) },
        update: {
          before: async (data) =>
            data.name === undefined ? { data } : { data: { ...data, name: cleanName(data.name) } },
        },
      },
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
          // Only the standard claims (`sub` is the user id). The default would copy the whole
          // user into the token: email, names and signature. The API needs none of them.
          definePayload: () => ({}),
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

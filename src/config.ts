import { z } from "zod";

const origin = z
  .string()
  .trim()
  .refine((value) => value !== "*", "a wildcard origin is not allowed")
  .pipe(z.url());

const environment = z.object({
  DATABASE_URL: z.string().min(1),
  // Signs sessions and encrypts the JWT private keys. Never log it, never commit it.
  BETTER_AUTH_SECRET: z.string().min(32, "must be at least 32 characters"),
  // The public address users reach (the web app's origin): also the JWT issuer and audience.
  BETTER_AUTH_URL: z.url(),
  // Comma separated. Explicit origins only, never "*" (see the security rules in the spec).
  TRUSTED_ORIGINS: z.string().optional(),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  JWT_EXPIRATION: z.string().default("15m"),
});

export interface Config {
  databaseUrl: string;
  secret: string;
  baseUrl: string;
  trustedOrigins: string[];
  port: number;
  jwtExpiration: string;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const parsed = environment.safeParse(env);
  if (!parsed.success) {
    // Only names and rules: the offending value could be the secret.
    const problems = parsed.error.issues.map(
      (issue) => `${issue.path.join(".") || "environment"}: ${issue.message}`,
    );
    throw new Error(`Invalid configuration. ${problems.join("; ")}`);
  }
  const values = parsed.data;

  const origins = (values.TRUSTED_ORIGINS ?? values.BETTER_AUTH_URL)
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  const checked = z.array(origin).safeParse(origins);
  if (!checked.success) {
    throw new Error("Invalid configuration. TRUSTED_ORIGINS: every entry must be an explicit URL");
  }

  return {
    databaseUrl: values.DATABASE_URL,
    secret: values.BETTER_AUTH_SECRET,
    baseUrl: values.BETTER_AUTH_URL,
    trustedOrigins: checked.data,
    port: values.PORT,
    jwtExpiration: values.JWT_EXPIRATION,
  };
}

import { describe, expect, it } from "vitest";

import { loadConfig } from "./config.js";

const valid = {
  DATABASE_URL: "postgres://lyrfold:lyrfold@localhost:5433/lyrfold",
  BETTER_AUTH_SECRET: "x".repeat(32),
  BETTER_AUTH_URL: "http://localhost:4200",
};

describe("loadConfig", () => {
  it("reads a complete environment and applies defaults", () => {
    const config = loadConfig(valid);

    expect(config.port).toBe(3000);
    expect(config.baseUrl).toBe("http://localhost:4200");
    expect(config.trustedOrigins).toEqual(["http://localhost:4200"]);
    expect(config.jwtExpiration).toBe("15m");
  });

  it("rejects a secret shorter than 32 characters", () => {
    expect(() => loadConfig({ ...valid, BETTER_AUTH_SECRET: "short" })).toThrow(
      /BETTER_AUTH_SECRET/,
    );
  });

  it("requires the database url", () => {
    const { DATABASE_URL: _omitted, ...rest } = valid;

    expect(() => loadConfig(rest)).toThrow(/DATABASE_URL/);
  });

  it("splits the trusted origins and trims them", () => {
    const config = loadConfig({
      ...valid,
      TRUSTED_ORIGINS: "http://localhost:4200, https://lyrfold.example ",
    });

    expect(config.trustedOrigins).toEqual(["http://localhost:4200", "https://lyrfold.example"]);
  });

  it("refuses a wildcard origin", () => {
    expect(() => loadConfig({ ...valid, TRUSTED_ORIGINS: "*" })).toThrow(/TRUSTED_ORIGINS/);
  });

  it("does not echo the secret in its error", () => {
    const secret = "tooshort-secret-value";

    try {
      loadConfig({ ...valid, BETTER_AUTH_SECRET: secret });
      expect.unreachable();
    } catch (error) {
      expect(String(error)).not.toContain(secret);
    }
  });
});

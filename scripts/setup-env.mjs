// Creates .env from .env.example with a fresh random secret. Never overwrites an existing one.
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

if (existsSync(".env")) {
  console.log(".env already exists: left untouched.");
  process.exit(0);
}
const secret = randomBytes(48).toString("base64url");
const example = readFileSync(".env.example", "utf8");
writeFileSync(".env", example.replace(/^BETTER_AUTH_SECRET=.*$/m, `BETTER_AUTH_SECRET=${secret}`));
console.log(".env created with a new BETTER_AUTH_SECRET.");

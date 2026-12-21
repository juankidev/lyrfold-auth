import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { Pool } from "pg";

import { createAuth, migrate } from "./auth.js";
import { loadConfig } from "./config.js";

const config = loadConfig();

// Better Auth's tables live in their own schema, apart from the API's.
const setup = new Pool({ connectionString: config.databaseUrl, max: 1 });
await setup.query("CREATE SCHEMA IF NOT EXISTS auth");
await setup.end();

const pool = new Pool({ connectionString: config.databaseUrl, options: "-c search_path=auth" });
const auth = createAuth(config, pool);
await migrate(auth);

const app = new Hono();
app.on(["GET", "POST"], "/api/auth/*", (c) => auth.handler(c.req.raw));
app.get("/health", (c) => c.json({ status: "ok" }));

const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
  console.log(`lyrfold-auth listening on :${info.port}`);
});

function shutdown() {
  server.close(() => {
    void pool.end().finally(() => process.exit(0));
  });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

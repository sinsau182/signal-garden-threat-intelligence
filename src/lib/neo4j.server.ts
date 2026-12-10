/**
 * Minimal Neo4j client over the HTTP transactional API (`/db/<name>/tx/commit`). No driver
 * dependency, so it runs in every server runtime. All statements in one call run in one
 * transaction: they all commit or none do. Server-only: it reads credentials from env.
 *
 *   NEO4J_URL       http://localhost:7474 (see infra/neo4j)
 *   NEO4J_USER      neo4j
 *   NEO4J_PASSWORD  required
 *   NEO4J_DATABASE  optional, default "neo4j"
 */
import { fetchWithTimeout } from "@/lib/upstream";

export type Statement = { statement: string; parameters?: Record<string, unknown> };
export type CypherResult = { columns: string[]; rows: unknown[][] };

export class Neo4jNotConfiguredError extends Error {
  override name = "Neo4jNotConfiguredError";
  constructor() {
    super(
      "Neo4j is not configured: set NEO4J_URL, NEO4J_USER and NEO4J_PASSWORD (see infra/neo4j)",
    );
  }
}

export function neo4jConfig(env: Record<string, string | undefined> = process.env) {
  const url = env["NEO4J_URL"];
  const user = env["NEO4J_USER"];
  const password = env["NEO4J_PASSWORD"];
  if (!url || !user || !password) return null;
  return {
    url: url.replace(/\/+$/, ""),
    database: env["NEO4J_DATABASE"] || "neo4j",
    auth: `Basic ${btoa(`${user}:${password}`)}`,
  };
}

export const isNeo4jConfigured = () => neo4jConfig() !== null;

/** Run statements in one transaction and return one result per statement. */
export async function cypher(
  statements: readonly Statement[],
  timeoutMs = 20_000,
): Promise<CypherResult[]> {
  const cfg = neo4jConfig();
  if (!cfg) throw new Neo4jNotConfiguredError();
  const res = await fetchWithTimeout(
    `${cfg.url}/db/${encodeURIComponent(cfg.database)}/tx/commit`,
    {
      method: "POST",
      headers: {
        authorization: cfg.auth,
        "content-type": "application/json",
        accept: "application/json;charset=UTF-8",
      },
      body: JSON.stringify({
        statements: statements.map((s) => ({ ...s, resultDataContents: ["row"] })),
      }),
    },
    timeoutMs,
  );
  if (res.status === 401) throw new Error("Neo4j rejected the credentials (HTTP 401)");
  if (!res.ok) throw new Error(`Neo4j HTTP ${res.status}`);
  const json = (await res.json()) as {
    results: { columns: string[]; data: { row: unknown[] }[] }[];
    errors: { code: string; message: string }[];
  };
  if (json.errors.length > 0)
    throw new Error(`Neo4j: ${json.errors.map((e) => `${e.code}: ${e.message}`).join("; ")}`);
  return json.results.map((r) => ({ columns: r.columns, rows: r.data.map((d) => d.row) }));
}

/** Rows of one result as objects keyed by column. */
export function records<T>(r: CypherResult | undefined): T[] {
  if (!r) return [];
  return r.rows.map((row) => Object.fromEntries(r.columns.map((c, i) => [c, row[i]])) as T);
}

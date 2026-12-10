import { createFileRoute } from "@tanstack/react-router";
import { SBOM_MAX_BYTES, SBOM_SOURCES, type SbomSource } from "@/lib/sbom";

/**
 * SBOM upload from build pipelines (design document 5.2.2: OEM build, through the API).
 *
 *   POST /api/public/sbom?product=<product id>&release=<firmware version>[&source=build]
 *   x-api-key: <VSOC_SBOM_API_KEY>        (or Authorization: Bearer <key>)
 *   body: CycloneDX JSON (1.4-1.6) or SPDX JSON (2.2-2.3)
 *
 * 201 filed and matched · 200 same file already filed for this release · 400 bad
 * parameters · 401 bad key · 413 too large · 422 rejected by the minimum-element checks.
 */
export const Route = createFileRoute("/api/public/sbom")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const authFailure = await authenticate(request);
        if (authFailure) return authFailure;

        const url = new URL(request.url);
        const product = url.searchParams.get("product")?.trim() ?? "";
        const release = url.searchParams.get("release")?.trim() ?? "";
        const source = (url.searchParams.get("source")?.trim() || "build") as SbomSource;
        const filename = url.searchParams.get("filename")?.trim().slice(0, 255) || null;
        if (!product || !release || release.length > 64 || product.length > 64)
          return problem(
            400,
            "Query parameters `product` and `release` are required (max 64 chars)",
          );
        if (!SBOM_SOURCES.includes(source))
          return problem(400, `\`source\` must be one of: ${SBOM_SOURCES.join(", ")}`);
        const declared = Number(request.headers.get("content-length") ?? 0);
        if (declared > SBOM_MAX_BYTES) return problem(413, "SBOM larger than 10 MB");
        const text = await request.text();
        if (text.length > SBOM_MAX_BYTES) return problem(413, "SBOM larger than 10 MB");

        const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
        const { fileSbom, SbomRejectedError } = await import("@/lib/sbom.server");
        try {
          const filed = await fileSbom(supabaseAdmin, {
            productId: product,
            release,
            source,
            filename,
            text,
            uploadedBy: "api-key",
          });
          const { error } = await supabaseAdmin.from("audit_log").insert({
            actor: null,
            action: filed.duplicate ? "sbom.upload.duplicate" : "sbom.upload",
            entity: "sboms",
            entity_id: filed.id,
            diff: JSON.parse(
              JSON.stringify({ via: "api", product, release, source, match: filed.match }),
            ),
          });
          if (error) console.error(`[audit] could not record sbom.upload: ${error.message}`);
          if (!filed.duplicate) {
            const { refreshThreatGraph } = await import("@/lib/threat-graph.server");
            const graphError = await refreshThreatGraph(supabaseAdmin);
            if (graphError) console.error(`[sbom] threat graph not refreshed: ${graphError}`);
          }
          return Response.json(filed, { status: filed.duplicate ? 200 : 201 });
        } catch (e) {
          if (e instanceof SbomRejectedError)
            return Response.json({ error: e.message, issues: e.issues }, { status: 422 });
          console.error("[sbom] upload failed:", e);
          return problem(500, "Could not file the SBOM");
        }
      },
    },
  },
});

const problem = (status: number, error: string) => Response.json({ error }, { status });

/** Constant-time check of the pipeline key in `x-api-key` or a Bearer token. */
async function authenticate(request: Request): Promise<Response | null> {
  const key = process.env["VSOC_SBOM_API_KEY"];
  if (!key) return problem(503, "SBOM upload API is not configured (VSOC_SBOM_API_KEY)");
  const bearer = /^Bearer ([^\s,]+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
  const given = request.headers.get("x-api-key") ?? bearer;
  if (!given) return problem(401, "Unauthorized");
  const { createHash, timingSafeEqual } = await import("node:crypto");
  const digest = (v: string) => createHash("sha256").update(v, "utf8").digest();
  if (!timingSafeEqual(digest(given), digest(key))) return problem(401, "Unauthorized");
  return null;
}

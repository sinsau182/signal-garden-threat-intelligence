// Server-only reads of public.ids_events shared by several server functions.
import type { supabaseAdmin } from "@/integrations/supabase/client.server";

type Admin = typeof supabaseAdmin;

/** Every IDS event since `since` (ISO time), paged so a busy fleet is not capped at the API row limit. */
export async function readEvents(admin: Admin, since: string, columns: string): Promise<unknown[]> {
  const out: unknown[] = [];
  for (let from = 0; from < 100_000; from += 1000) {
    const { data, error } = await admin
      .from("ids_events" as never)
      .select(columns)
      .gte("occurred_at", since)
      .order("id")
      .range(from, from + 999);
    if (error) throw new Error(error.message);
    out.push(...(data as unknown[]));
    if (data.length < 1000) break;
  }
  return out;
}

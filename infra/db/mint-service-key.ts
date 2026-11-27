// Prints a Supabase-style service-role key (HS256 JWT) for the local database.
// Usage: JWT_SECRET=... bun infra/db/mint-service-key.ts
import { SignJWT } from "jose";

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) throw new Error("JWT_SECRET (>= 32 chars) required");

const key = await new SignJWT({ role: "service_role", iss: "vsoc-local" })
  .setProtectedHeader({ alg: "HS256", typ: "JWT" })
  .setIssuedAt()
  .setExpirationTime("10y")
  .sign(new TextEncoder().encode(secret));
console.log(key);

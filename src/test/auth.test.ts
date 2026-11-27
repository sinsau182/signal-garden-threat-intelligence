// @vitest-environment node
import { describe, expect, it } from "vitest";
import { canUseApp, isAdmin, knownRoles } from "@/lib/auth/roles";
import { safeReturnTo, seal, unseal } from "@/lib/auth/session.server";

const SECRET = "x".repeat(48);

describe("safeReturnTo", () => {
  it("keeps same-site relative paths", () => {
    expect(safeReturnTo("/threat-intel?tab=kev")).toBe("/threat-intel?tab=kev");
  });

  it.each([
    ["absolute URL", "https://evil.example/"],
    ["protocol-relative URL", "//evil.example/x"],
    ["backslash trick", "/\\evil.example"],
    ["auth loop", "/api/auth/login"],
    ["sign-in page", "/auth?error=failed"],
    ["empty", ""],
    ["missing", null],
  ])("rejects %s", (_name, value) => {
    expect(safeReturnTo(value)).toBe("/");
  });
});

describe("sealed cookies", () => {
  it("round-trips a payload", async () => {
    const token = await seal({ sub: "u1", roles: ["vsoc-analyst"] }, 60, SECRET, "session");
    expect(await unseal<{ sub: string }>(token, SECRET, "session")).toMatchObject({ sub: "u1" });
  });

  it("is unreadable without the key and rejects tampering", async () => {
    const token = await seal({ sub: "u1" }, 60, SECRET, "session");
    expect(token).not.toContain("u1");
    expect(await unseal(token.slice(0, -4) + "AAAA", SECRET, "session")).toBeNull();
    expect(await unseal(token, "y".repeat(48), "session")).toBeNull();
  });

  it("does not accept a login cookie as a session cookie", async () => {
    const token = await seal({ sub: "u1" }, 60, SECRET, "login");
    expect(await unseal(token, SECRET, "session")).toBeNull();
  });

  it("expires", async () => {
    const token = await seal({ sub: "u1" }, 1, SECRET, "session");
    await new Promise((r) => setTimeout(r, 2100));
    expect(await unseal(token, SECRET, "session")).toBeNull();
  });
});

describe("roles", () => {
  it("keeps only known vSOC roles", () => {
    expect(knownRoles(["offline_access", "org-admin", 42, "uma_authorization"])).toEqual([
      "org-admin",
    ]);
  });

  it("lets internal roles into the app but not suppliers or role-less users", () => {
    expect(canUseApp({ roles: ["vsoc-analyst"] })).toBe(true);
    expect(canUseApp({ roles: ["supplier"] })).toBe(false);
    expect(canUseApp({ roles: [] })).toBe(false);
  });

  it("treats org and platform admins as admins", () => {
    expect(isAdmin({ roles: ["org-admin"] })).toBe(true);
    expect(isAdmin({ roles: ["platform-admin"] })).toBe(true);
    expect(isAdmin({ roles: ["psirt-lead"] })).toBe(false);
  });
});

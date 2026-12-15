/**
 * vSOC roles (design document 2.4). They are Keycloak realm roles: Keycloak is the
 * source of truth and the app only reads them from the access token.
 * Client-safe: no secrets, no server imports.
 */
export const ROLES = [
  "vsoc-analyst",
  "product-security-engineer",
  "psirt-lead",
  "compliance-officer",
  "org-admin",
  "platform-admin",
  "supplier",
] as const;

export type Role = (typeof ROLES)[number];

export type SessionUser = {
  /** Keycloak user id (`sub`). */
  id: string;
  email: string | null;
  name: string | null;
  roles: Role[];
};

const ROLE_SET: ReadonlySet<string> = new Set(ROLES);

/** Keep only roles the app knows about; ignore Keycloak defaults such as `offline_access`. */
export function knownRoles(raw: readonly unknown[] | undefined): Role[] {
  return (raw ?? []).filter((r): r is Role => typeof r === "string" && ROLE_SET.has(r));
}

/** Roles allowed into the internal web app. Suppliers use the Supplier Portal only. */
const APP_ROLES: readonly Role[] = ROLES.filter((r) => r !== "supplier");

export const hasAnyRole = (user: Pick<SessionUser, "roles">, roles: readonly Role[]) =>
  user.roles.some((r) => roles.includes(r));

export const canUseApp = (user: Pick<SessionUser, "roles">) => hasAnyRole(user, APP_ROLES);

/** Feed control and organization settings (design document 2.4). */
export const ADMIN_ROLES: readonly Role[] = ["org-admin", "platform-admin"];

export const isAdmin = (user: Pick<SessionUser, "roles">) => hasAnyRole(user, ADMIN_ROLES);

/** Roles that may file and re-check SBOMs (design document 2.4: Product Security Engineer). */
export const SBOM_EDITOR_ROLES: readonly Role[] = ["product-security-engineer", ...ADMIN_ROLES];
export const canEditSbom = (user: Pick<SessionUser, "roles">) =>
  hasAnyRole(user, SBOM_EDITOR_ROLES);

/** Roles that may change compliance assessment status. */
export const COMPLIANCE_EDITOR_ROLES: readonly Role[] = ["compliance-officer", ...ADMIN_ROLES];
export const canEditCompliance = (user: Pick<SessionUser, "roles">) =>
  hasAnyRole(user, COMPLIANCE_EDITOR_ROLES);

/** Roles that may create and edit attack trees (TARA work: ISO/SAE 21434 clause 15). */
export const ATTACK_TREE_EDITOR_ROLES: readonly Role[] = [
  "product-security-engineer",
  "psirt-lead",
  ...ADMIN_ROLES,
];
export const canEditAttackTrees = (user: Pick<SessionUser, "roles">) =>
  hasAnyRole(user, ATTACK_TREE_EDITOR_ROLES);

/** Roles that may curate clear web incidents (threat intel analysts and PSIRT). */
export const INCIDENT_EDITOR_ROLES: readonly Role[] = [
  "vsoc-analyst",
  "psirt-lead",
  "product-security-engineer",
  ...ADMIN_ROLES,
];
export const canEditIncidents = (user: Pick<SessionUser, "roles">) =>
  hasAnyRole(user, INCIDENT_EDITOR_ROLES);

/** Roles that may add, edit and delete products and releases (same people who file SBOMs). */
export const PRODUCT_EDITOR_ROLES: readonly Role[] = SBOM_EDITOR_ROLES;
export const canEditProducts = (user: Pick<SessionUser, "roles">) =>
  hasAnyRole(user, PRODUCT_EDITOR_ROLES);

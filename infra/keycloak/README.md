# Keycloak (sign-in)

vSOC signs users in through Keycloak with OpenID Connect, as the design document
(section 9.1) specifies. The realm is defined as code in `realm/vsoc-realm.json`.

## What the realm enforces

| Rule                   | Setting                                                             |
| ---------------------- | ------------------------------------------------------------------- |
| Invite-only            | Self-registration off. Admins create users.                         |
| Multi-factor           | Every new user must set up an authenticator app (TOTP).             |
| Password policy        | At least 12 characters, not the username or email, no reuse of 3.   |
| Brute-force protection | Lockout after 5 failures, backing off up to 15 minutes.             |
| Token lifetime         | Access tokens 15 minutes. Session idle 30 minutes, max 10 hours.    |
| Login flow             | Authorization code with PKCE (S256). No implicit or password grant. |
| Roles                  | The seven roles from design document 2.4, as realm roles.           |

Clients:

- `vsoc-web`: the web app. A confidential, server-side client. Tokens never reach the browser.
- `vsoc-desktop`: reserved for the Tauri client. A public client with PKCE and a loopback redirect.
- `vsoc-api`: the audience that the Rust API requires in access tokens.

## Run it locally

```sh
cd infra/keycloak
cp .env.example .env          # set an admin password and a client secret
docker compose up -d          # http://localhost:8180, admin console at /admin
```

Then put the matching values in the web app's `.env.local`. The variable list is in
`.env.example` at the repository root. `OIDC_CLIENT_SECRET` must equal
`VSOC_WEB_CLIENT_SECRET`. Restart `bun run dev` after editing `.env.local`.

The realm is imported only when it does not exist yet. To apply changes to
`vsoc-realm.json` locally, run `docker compose down -v && docker compose up -d`.
This wipes local users.

## Login theme

The sign-in pages use the `vsoc` theme in `themes/vsoc/login`, so they match the web app.
It extends Keycloak's built-in `keycloak.v2` theme and only overrides colors, fonts and the
brand mark. The colors are copied from the dark tokens in `src/styles.css`. When those tokens
change, update `themes/vsoc/login/resources/css/vsoc.css` to match.

In development, theme caching is off, so edits show up on the next page reload. The realm
file sets `loginTheme` to `vsoc`. A realm imported before that setting existed needs it set
once, under **Realm settings**, **Themes**, or with:

```sh
docker exec vsoc-keycloak /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"
docker exec vsoc-keycloak /opt/keycloak/bin/kcadm.sh update realms/vsoc -s loginTheme=vsoc
```

In production, copy `themes/vsoc` into `/opt/keycloak/themes/` in the Keycloak image.

## Add a user

1. Open http://localhost:8180/admin and sign in with the admin account from `.env`.
2. Switch to the **vsoc** realm, then go to **Users**, **Add user**.
3. Set the email, tick **Email verified**, and save.
4. Under **Credentials**, set a temporary password.
5. Under **Role mapping**, assign at least one vSOC role. Users without one are turned away.
   `org-admin` or `platform-admin` can run feeds.

On first sign-in the user changes the temporary password and sets up an authenticator app.

## Before production

The compose file is for development only. Production needs:

- `start` instead of `start-dev`, with PostgreSQL as the Keycloak database.
- TLS and a public hostname (`KC_HOSTNAME`), for example `https://sso.example.com`.
- SMTP settings, so that email verification and password reset work.
- The production callback in the `vsoc-web` redirect URIs:
  `https://<app-host>/api/auth/callback`.
- In the web app's hosting secrets: `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`,
  `APP_BASE_URL`, `SESSION_SECRET` and `SUPABASE_SERVICE_ROLE_KEY`.
- Optionally, your company identity provider (Entra ID, Okta, Google Workspace) added as a
  Keycloak identity provider, for true single sign-on.

# Local development database

Postgres 17 + PostgREST behind a gateway at `http://127.0.0.1:54321`, shaped like the
Supabase REST API so the app's server-side admin client works unchanged. Dev only;
production uses Lovable Cloud.

```sh
cp infra/db/.env.example infra/db/.env        # fill with: openssl rand -hex 32
docker compose -f infra/db/docker-compose.yml up -d   # first start applies drizzle/migrations
JWT_SECRET=<from infra/db/.env> bun infra/db/mint-service-key.ts
```

Put the result in `.env.local`:

```
SUPABASE_URL=http://127.0.0.1:54321
SUPABASE_SERVICE_ROLE_KEY=<minted key>
```

Psql: `docker exec -it vsoc-db psql -U postgres`. Reset (wipes data, re-runs migrations):
`docker compose -f infra/db/docker-compose.yml down -v && ... up -d`.

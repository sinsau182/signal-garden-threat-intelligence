# Neo4j for attack trees

Attack trees (Attack trees page, ISO/SAE 21434 clauses 15.6-15.7) are stored as a graph:

```
(:Product)-[:HAS_TREE]->(:AttackTree)-[:ROOT]->(:AttackNode)-[:CHILD {ord}]->(:AttackNode)
(:AttackNode)-[:EXPLOITS]->(:Vulnerability {id: "CVE-..."})
(:AttackNode)-[:USES]->(:Technique {id: "T0866"})
```

## Run locally

```sh
cp infra/neo4j/.env.example infra/neo4j/.env      # set NEO4J_PASSWORD
docker compose -f infra/neo4j/docker-compose.yml --env-file infra/neo4j/.env up -d
```

Then add to the web app's `.env.local`:

```
NEO4J_URL=http://localhost:7474
NEO4J_USER=neo4j
NEO4J_PASSWORD=<same as infra/neo4j/.env>
# NEO4J_DATABASE=neo4j
```

Restart `bun run dev`. The app creates its constraints and indexes on first use.
Neo4j Browser is at http://localhost:7474 for ad-hoc queries, for example every tree that
relies on one CVE:

```cypher
MATCH (n:AttackNode)-[:EXPLOITS]->(:Vulnerability {id: "CVE-2021-44228"})
MATCH (t:AttackTree {id: n.treeId})
RETURN t.name, n.label
```

## Production

Use a managed Neo4j (AuraDB) or a self-hosted instance reachable from the app over HTTPS,
and set the same three variables in the hosting secret store. Without them the Attack trees
page still opens, explains the setup and lets you export a draft as JSON, but cannot save.

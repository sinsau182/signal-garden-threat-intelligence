# Neo4j graph (design document 6.1, 6.4)

Neo4j holds a **derived copy** of data that lives in PostgreSQL (6.4): it is rebuilt from the
database after every feed run that brings in data, after every SBOM upload or re-check (UI
and CI API), and on demand with "Rebuild from PostgreSQL" on Threat Intel › Graph. Losing it loses nothing. Code: `src/lib/threat-graph*.ts`.

## Graph model

Asset hierarchy and vulnerabilities (6.1):

```
(:Vehicle)-[:CONTAINS]->(:ECU)-[:RUNS]->(:Firmware)-[:CONTAINS]->(:Component)-[:HAS_VULN]->(:CVE)
(:Product)-[:HAS_FIRMWARE]->(:Firmware)          every uploaded SBOM release of a product line
(:ThreatActor)-[:USES]->(:Technique)             MITRE ATT&CK groups and techniques
```

Topology for attack-path generation (5.2.1, 5.6.2), from `config/vehicle-topology.json`:

```
(:ECU)-[:HAS_INTERFACE]->(:Interface {exposure})-[:CONNECTS]->(:ECU)
(:ECU)-[:CONNECTS]->(:Network)-[:CONNECTS]->(:ECU)
(:Network)-[:ROUTES_TO {via}]->(:Network)        routing through a gateway ECU
(:ECU)-[:CONNECTS]->(:TaraAsset {impact})
```

Supply chain, compliance and threat actors (Threat Intel › Graph, the relationship graph):

```
(:ECU)-[:SUPPLIED_BY]->(:Supplier)               Tier-1 supplier, from the topology config
(:Component)-[:SUPPLIED_BY]->(:Supplier)         from the SBOM component's supplier field
(:Vehicle|Product)-[:SUBJECT_TO]->(:Regulation)  from the topology config, with compliance counts
(:ThreatActor)-[:EXPLOITS]->(:CVE)               CVEs MITRE ATT&CK cites a group exploiting
```

ATT&CK has no CVE field: the CVE ids come from the text of the group, its "uses"
relationships and campaigns attributed to it. Only the Enterprise matrix cites CVEs, so the
ATT&CK feed ingests it too (~55 MB; `VSOC_ATTACK_ENTERPRISE=0` skips it).

The relationship graph starts from one node (search or a quick seed) and grows outward a
step at a time (`neighboursQuery`, at most 8 neighbours per relationship type and 120
nodes). Firmware is walked through but not drawn, and techniques are shown but not walked
through, since one technique is used by dozens of groups.

Exploit maturity is a property on `CVE` (`exploitMaturity: "poc"` from Exploit-DB / GitHub
PoC intel), not a separate node.

Analyst work, stored in PostgreSQL (`attack_trees`, `attack_paths`) and projected here:

```
(:Product)-[:HAS_TREE]->(:AttackTree)-[:ROOT]->(:AttackNode)-[:CHILD {ord}]->(:AttackNode)
(:AttackNode)-[:EXPLOITS]->(:CVE)                (:AttackNode)-[:USES]->(:Technique)
(:AttackPath)-[:STARTS_AT]->(:Interface)         (:AttackPath)-[:TARGETS]->(:TaraAsset)
(:AttackPath)-[:HAS_STEP {ord}]->(:PathStep)-[:LOCATED_ON]->(:ECU)
(:PathStep)-[:EXPLOITS]->(:CVE)                  (:PathStep)-[:USES]->(:Technique)
```

## Queries from the design document

Which threat actors exploit a CVE in your SBOMs:

```cypher
MATCH (x:ThreatActor)-[:EXPLOITS]->(v:CVE)<-[:HAS_VULN]-(c:Component)
RETURN x.name, v.id, collect(DISTINCT c.name)
```

Which vehicles and ECUs a CVE reaches (6.1, used by Vulnerabilities › Affected products):

```cypher
MATCH (cve:CVE {id: $cveId})<-[:HAS_VULN]-(c:Component)<-[:CONTAINS]-(f:Firmware)
      <-[:RUNS]-(e:ECU)<-[:CONTAINS]-(v:Vehicle)
RETURN v.model, v.variant, collect(DISTINCT e.name), collect(DISTINCT f.version)
```

Candidate attack paths, entry interface to TARA asset (5.6.2, used by Attack paths):

```cypher
MATCH p = (i:Interface)-[:CONNECTS|ROUTES_TO*1..6]->(a:TaraAsset)
WHERE all(x IN nodes(p) WHERE single(y IN nodes(p) WHERE y = x))
RETURN i.id, [x IN nodes(p) WHERE x:ECU | x.id], a.id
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
and set the same three variables in the hosting secret store. Without them attack trees and
attack paths still save to PostgreSQL; the graph views, path generation and the vehicle
lookup show a setup message.

# Custom Operation Enforcement

Proxima Engine applies provider-aware operation policies to tenant application requests. Cloud delivers the versioned policy with the assigned Engine configuration; Engine validates the policy and enforces it through the provider adapter and native database permissions.

## Operations

The `allowed_operations` field supports:

| Operation | Meaning |
|---|---|
| `read` | Read tenant-authorized data |
| `write` | Create or modify tenant-authorized data |
| `delete` | Delete tenant-authorized data |
| `schema_admin` | Trusted schema and provider administration workflow |

Tenant application identities use the declared data operations. Schema administration remains a separate authenticated workflow. An empty operation list leaves the existing tenant and provider permissions in place. Unknown operation values are rejected.

## Provider enforcement

| Provider | Enforcement |
|---|---|
| PostgreSQL | Tenant-role grants and row-level security |
| MySQL | Database-scoped DML grants and MySQL statement classification |
| MariaDB | MariaDB grants and MySQL-compatible statement classification |
| CockroachDB | Tenant-role grants and supported row policies |
| MongoDB | OP_MSG command classification and tenant database permissions |
| Redis | RESP command allow-list and tenant key namespace |
| Microsoft SQL Server | TDS batch classification and tenant login/database permissions |
| SQLite | Tenant-bound statement adapter and private database file |
| Oracle Database | Separate application account with per-object grants |
| Amazon DynamoDB | Tenant IAM actions and `dynamodb:LeadingKeys` conditions |
| Apache Cassandra | Tenant CQL executor with SELECT/MODIFY grants and write/delete classification |
| Elasticsearch | Elasticsearch role privileges scoped to the tenant index namespace |
| OpenSearch | OpenSearch Security role actions scoped to the tenant index namespace |

The policy uses one provider-neutral operation vocabulary. Engine translates it into the permissions and request controls supported by each provider. Cassandra's native MODIFY permission is refined by the Engine CQL executor to distinguish write and delete. Oracle keeps the schema owner separate from the application account.

## Policy deployment

1. Create or update the organization policy.
2. Select the database provider and declare the allowed operations.
3. Compile and validate the provider enforcement plan.
4. Deploy the policy to the selected Engine assignments.
5. Engine validates the policy version and assignment, applies the provider controls and acknowledges the deployed revision.
6. Confirm the policy status for every assigned node.

## Application requirements

- Connect through the assigned Engine runtime or tenant-bound provider adapter.
- Resolve tenant identity from authenticated server-side application state.
- Use the tenant application identity for ordinary data operations.
- Keep provider administration credentials in the trusted provisioning service.
- Use the provider's native TLS verification and permissions.

## API

| Operation | Endpoint |
|---|---|
| Create or update policy | `/api/v1/policies`, `/api/v1/policies/{id}` |
| Compile provider policy | `POST /api/v1/policies/compile` |
| Deploy policy | `POST /api/v1/policies/{id}/deploy` |
| Read per-node deployment results | `GET /api/v1/policies/{id}/deployments` |
| Engine acknowledgement | `POST /api/v1/nodes/policies/ack` |
| Prepare rollback policy | `POST /api/v1/policies/{id}/rollback` |

## Build and verify

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo check -p proxima-engine
cargo test -p proxima-engine
bash scripts/verify-tenant-security.sh
```

Use provider acceptance scripts against disposable instances and retain the Engine revision, provider version, policy version and test results.

# Amazon DynamoDB quickstart

Proxima generates tenant-scoped IAM policy for an exact table ARN. AWS enforces tenant partition access through `dynamodb:LeadingKeys`; the partition key must contain the authenticated tenant ID.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Generate the policy

```rust
use proxima_engine::dynamodb_tenant::DynamoTenant;

let tenant = DynamoTenant::new(
    "tenant-a",
    "arn:aws:dynamodb:us-east-1:123456789012:table/proxima-records",
)?;
let policy = tenant.iam_policy();
```

Attach the policy to the tenant-specific IAM role. Restrict it to the exact table ARN; do not attach a broad role or wildcard table policy.

## 3. Verify with real IAM

Use a dedicated disposable AWS account, two tenant roles and a test table with `tenant_id` as its partition key:

```bash
export AWS_REGION=us-east-1
export AWS_PROFILE_TENANT_A=proxima-tenant-a
export AWS_PROFILE_TENANT_B=proxima-tenant-b
export DYNAMODB_TEST_TABLE=proxima-tenant-acceptance
export DYNAMODB_PARTITION_KEY=tenant_id
export DYNAMODB_SORT_KEY=record_id
bash scripts/test-dynamodb-leading-keys-aws.sh
```

The acceptance script checks own-tenant reads/writes and cross-tenant denial and removes only its uniquely named canary records. Never point it at production data.

**Next:** [Complete DynamoDB guide](DYNAMODB_TENANCY.md) · [Security](SECURITY.md)


## 2A. Create the disposable AWS test resources

Use a dedicated AWS test account, not a production account. Create a disposable table with a string partition key named `tenant_id` and a sort key named `record_id`. Create two separate IAM roles, one for Tenant A and one for Tenant B. Configure each role's trust relationship so only the trusted application backend or its test principal can assume it.

## 2B. Review and attach the generated policy

The generated policy is scoped to the exact table ARN and tenant partition key. Review the JSON before attaching it to the corresponding tenant role. Do not add broad DynamoDB permissions, wildcard table resources, Scan, PartiQL, stream or table-administration actions to the application role. Check role trust policies, permissions boundaries, resource policies and organization SCPs for alternate paths that could bypass the condition.

The application must derive the tenant ID from authenticated membership and use credentials for that tenant's role. The partition-key value must be the authenticated tenant ID; a value supplied by an untrusted client is not an authorization decision.

## 2C. Verify both tenant roles

Configure the two AWS CLI profiles to assume the separate roles and run the acceptance script. Confirm own-partition reads and writes succeed while cross-tenant GetItem/Query and Scan are denied. The script uses uniquely named canary records and removes only those records. Keep the test table disposable.

## 2D. Production checklist

- Use exact table ARNs and tenant-specific IAM roles.
- Verify the actual partition key and every access pattern.
- Review role trust, resource policies, permissions boundaries and SCPs.
- Keep administrative credentials outside application processes.
- Test cross-tenant denial with real AWS IAM; DynamoDB Local does not prove AWS IAM LeadingKeys enforcement.

See [DynamoDB tenant isolation](DYNAMODB_TENANCY.md) for policy scope, test-account requirements and the security boundary.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## Amazon DynamoDB IAM isolation topology

~~~mermaid
flowchart LR
 App[Trusted application backend] --> STS[AWS STS AssumeRole]
 STS --> A[IAM role: tenant A]
 STS --> B[IAM role: tenant B]
 A -->|LeadingKeys = tenant-a| D[(DynamoDB table)]
 B -->|LeadingKeys = tenant-b| D
~~~

The acceptance script uses two distinct IAM profiles in the same dedicated AWS account and a disposable table with tenant_id as the partition key and record_id as the sort key. It checks caller identities, table ARN and key schema before writing uniquely named canary items. AWS evaluates dynamodb:LeadingKeys against the partition-key value for the assumed tenant role. The script requires AWS CLI v2 and jq. DynamoDB Local does not evaluate AWS IAM policy conditions and cannot establish LeadingKeys enforcement.

## Reproducible acceptance run

~~~bash
export AWS_REGION=us-east-1
export AWS_PROFILE_TENANT_A=proxima-tenant-a
export AWS_PROFILE_TENANT_B=proxima-tenant-b
export DYNAMODB_TEST_TABLE=proxima-tenant-acceptance
export DYNAMODB_PARTITION_KEY=tenant_id
export DYNAMODB_SORT_KEY=record_id
bash scripts/test-dynamodb-leading-keys-aws.sh
~~~

## Troubleshooting

An AccessDenied response requires checking the active AWS profile, role trust relationship, exact table ARN, region, permissions boundary and organization SCP. A table schema error means the configured partition or sort key names do not match DescribeTable. If both profiles resolve to the same ARN, the test has not established distinct tenant identities and will stop. Do not grant Scan or wildcard table access to bypass a failed Query or GetItem test.

## Release checks

- Record the Engine commit, provider product/version and runtime configuration used by the test.
- Run the acceptance procedure against a disposable instance matching the deployment version.
- Verify tenant-local operations and cross-tenant denial using distinct tenant identities.
- Confirm native roles, policies, TLS settings and credential mappings survive restart.
- Keep credentials and private keys in a secret manager; do not commit test secrets.

## Further reading

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Verification and test guide](VERIFICATION.md)

# Live Tenant Security Lab

Run Proxima Engine locally and watch real tenant-security tests run against the PostgreSQL wire listener. The lab creates its own disposable PostgreSQL and PgBouncer services, provisions tenant accounts, sends database requests, and records the results.

## Quick start

**Requirements**

- Linux, Ubuntu, or Windows 11 with WSL 2.
- Docker Engine with the Docker Compose plugin.
- Rust stable and Cargo.
- Python 3, Bash, and curl.
- A working internet connection for the first image pulls and Rust dependency build.

Clone the repository:

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
```

Run the lab:

```bash
bash scripts/verify-tenant-security.sh --demo
```

The default PostgreSQL run provisions 50,000 tenant accounts and exercises up to 25,000 concurrent client sessions. The run may take time and needs substantial memory, CPU and file descriptors. Start with the smaller command below before using the full profile.

## Run a smaller test

```bash
bash scripts/verify-tenant-security.sh --demo --database postgres --tenants 5000 --concurrency 500
```

Change the tenant count and concurrency independently. The PostgreSQL profile uses one database service with tenant-specific database roles; it does not start one database container per tenant.

## Run the provider suites

Run the PostgreSQL live lab and the provider acceptance suites:

```bash
bash scripts/verify-tenant-security.sh --demo --database all
```

Run a single provider:

```bash
bash scripts/verify-tenant-security.sh --demo --database mysql
bash scripts/verify-tenant-security.sh --demo --database mongodb
bash scripts/verify-tenant-security.sh --demo --database redis
```

Available values for `--database`:

`all`, `postgres`, `mysql`, `mariadb`, `cockroach`, `mongodb`, `redis`, `sqlserver`, `sqlite`, `oracle`, `dynamodb`, `cassandra`, `elasticsearch`, `opensearch`.

PostgreSQL runs the high-scale live profile. The other providers run their existing provider-specific tests. Some require a local database service; DynamoDB requires AWS test credentials and IAM permissions, while Elasticsearch and OpenSearch require secured test clusters. The report shows the result for each provider, including tests that could not run because a service or credential was unavailable.

## Windows

From the repository root, run either command:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1
```

```powershell
pwsh -NoProfile -File scripts/proxima-security-lab.ps1
```

The script uses WSL 2 when available. Otherwise, install Git Bash and Python 3. For a smaller run:

```powershell
pwsh -NoProfile -File scripts/proxima-security-lab.ps1 -Database postgres -Tenants 5000 -Concurrency 500
```

## Configuration

The demo accepts these command-line options:

| Option | Default | Description |
|---|---:|---|
| `--database` | `all` | Run all provider suites or select one provider. |
| `--tenants` | `50000` | Number of PostgreSQL tenant accounts to provision. |
| `--concurrency` | `25000` | Maximum concurrent PostgreSQL client sessions; maximum supported setting is 50,000. |
| `--ramp-interval-ms` | `1000` | Delay between session launch batches. Set to `0` to disable the delay. |
| `--port` | `6432` | Proxima PostgreSQL listener port. |
| `--output-dir` | `verification-results` | Directory for run reports and logs. |
| `--no-build` | Off | Use existing Engine binaries and images instead of rebuilding. |
| `--keep-resources` | Off | Keep the lab's PostgreSQL containers and private fixture files after the run. |

Example with custom settings:

```bash
bash scripts/verify-tenant-security.sh --demo \
  --database postgres \
  --tenants 10000 \
  --concurrency 1000 \
  --ramp-interval-ms 500 \
  --port 7432
```

The following environment variables configure the local service ports:

| Variable | Default |
|---|---:|
| `PROXIMA_ENGINE_HOST_PORT` | `6432` |
| `PROXIMA_POSTGRES_HOST_PORT` | `15432` |
| `PROXIMA_PGBOUNCER_HOST_PORT` | `16432` |
| `PROXIMA_METRICS_HOST_PORT` | `19090` |
| `PROXIMA_DASHBOARD_HOST_PORT` | `19080` |

Example:

```bash
PROXIMA_ENGINE_HOST_PORT=7432 \
PROXIMA_POSTGRES_HOST_PORT=15432 \
PROXIMA_PGBOUNCER_HOST_PORT=16432 \
bash scripts/verify-tenant-security.sh --demo --database postgres
```

Ports must be available and must not overlap. The lab checks them before starting its services.

For a high-concurrency run in Linux or WSL, check the open-file limit:

```bash
ulimit -n
ulimit -n 65536
```

If your system does not allow the second command, raise the permitted file-descriptor limit for your WSL/Linux user before starting the lab. Reduce concurrency on machines with limited resources.

## What the lab tests

The PostgreSQL live profile sends requests through the running Proxima Engine listener. It checks:

- Tenant access to its own records.
- Cross-tenant reads, inserts, updates and deletes.
- Attempts to switch to another tenant's database role.
- Attempts to disable row-level security.
- Missing, expired, tampered and unassigned tenant credentials.
- Break-glass access, tenant restrictions, expiry and replay protection.
- Durable break-glass audit records.

The terminal displays test progress and observed request outcomes. Latency and concurrency figures are measured during the run.

## Reports

Each run creates a timestamped directory under `verification-results/`. The main files are:

| File | Contents |
|---|---|
| `report.md` | Run summary and provider results. |
| `report.html` | Browser-readable report. |
| `report.json` | Machine-readable run details. |
| `events.jsonl` | Timestamped live test events. |
| `metrics.json` | Request counts, throughput and latency measurements. |
| `live-test.log` | PostgreSQL test output. |
| `resource-samples.csv` | Docker CPU, memory, network and disk-I/O samples. |

The PostgreSQL report includes the tenant count, configured and observed concurrency, test outcomes, break-glass audit count and per-scenario latency percentiles. Provider results are reported separately.

## Keep or remove test resources

By default, the lab removes the PostgreSQL containers, volumes and temporary credentials it created when the run ends.

To keep the PostgreSQL services and private fixture files for inspection:

```bash
bash scripts/verify-tenant-security.sh --demo --database postgres --tenants 5000 --concurrency 500 --keep-resources
```

The command prints the exact Compose cleanup command for that run. Use that command when you are finished inspecting the resources. Do not delete unrelated Docker containers or volumes.

## Troubleshooting

- **Docker is unavailable:** start Docker Desktop or the Docker service, then check `docker compose version`.
- **A port is already in use:** choose another value for the corresponding `PROXIMA_*_HOST_PORT` variable.
- **The file-descriptor limit is too low:** lower `--concurrency` or raise the Linux/WSL limit.
- **An external provider is skipped:** configure its required service and credentials, then run that provider again.
- **A test fails:** open the run's `report.md`, `report.json` and provider log files under `verification-results/`.

The lab runs locally and does not trigger GitHub Actions. Use disposable test environments only.

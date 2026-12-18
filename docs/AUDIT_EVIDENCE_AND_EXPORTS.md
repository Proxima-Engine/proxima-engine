# Audit Evidence and Exports

Agata Proxima records security evidence in Proxima Engine and operational audit events in Agata Proxima Cloud. The two records work together to provide a traceable view of database enforcement and platform administration.

## Architecture

```mermaid
flowchart LR
  App[Application] --> Engine[Proxima Engine]
  Engine --> DB[(Database provider)]
  Engine --> Ledger[Signed local evidence ledger]
  Ledger -->|Evidence delivery| Cloud[Agata Proxima Cloud]
  Cloud --> Audit[Organization audit events]
  Audit --> DD[Datadog Logs]
  Audit --> SP[Splunk HEC]
  Audit --> S3[Amazon S3]
```

## Evidence sources

| Source | Recorded information |
|---|---|
| Proxima Engine | Signed, hash-linked runtime evidence, verification results and Engine identity |
| Agata Proxima Cloud | Organization, user, policy, tenant, credential, billing and deployment audit events |
| External destinations | Exported organization audit events delivered to Datadog Logs, Splunk HEC or Amazon S3 |

The Engine maintains its local evidence ledger and provides the verifier. Cloud receives configured evidence and maintains organization audit events and external export destinations.

## Verify Engine evidence

Clone the Engine repository:

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
```

Use the verifier and signing configuration described in [Verification and CLI](VERIFICATION.md). Retain the Engine commit, node identity, evidence digest and verification result with the deployment record.

## Configure hosted audit exports

In Agata Proxima Cloud, configure the organization's audit export destination and credentials. Available destinations are:

- Datadog Logs
- Splunk HTTP Event Collector (HEC)
- Amazon S3

Use the Cloud [Audit Export Integrations](https://github.com/Agata-Proxima/Agata-proxima/blob/main/docs/audit-export-integrations.md) guide for destination configuration, delivery status and troubleshooting.

## Operational workflow

1. Verify the Engine evidence ledger.
2. Confirm the corresponding organization event is present in Cloud.
3. Check the export delivery status.
4. Confirm receipt in the destination system.
5. Retain the source revision, event identifier, destination, delivery timestamp and evidence digest.

Keep signing keys, database credentials, provider tokens and customer audit records in their approved secret and evidence stores.

## Related guides

- [Engine architecture](ARCHITECTURE.md)
- [Node enrollment](NODE_ENROLLMENT.md)
- [Verification and CLI](VERIFICATION.md)
- [Tenant credential revocation](TENANT_CREDENTIAL_REVOCATION.md)

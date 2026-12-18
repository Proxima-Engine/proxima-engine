# Audit evidence and external exports

Proxima Engine records signed runtime evidence locally. Agata Proxima Cloud collects platform audit events and delivers configured exports to external observability and storage destinations.

## Evidence and export architecture

```mermaid
flowchart LR
  App[Application traffic] --> Engine[Proxima Engine]
  Engine --> DB[(Database provider)]
  Engine --> Ledger[Signed local evidence ledger]
  Ledger --> Verify[Local evidence verifier]
  Ledger --> Ingest[Authenticated evidence ingestion]
  Cloud[Agata Proxima Cloud audit events] --> Export[Audit export delivery]
  Ingest --> Cloud
  Export --> Datadog[Datadog Logs]
  Export --> Splunk[Splunk HEC]
  Export --> S3[Amazon S3]
```

## Engine evidence ledger

The Engine maintains a local, signed and hash-linked attestation ledger. Evidence records capture the runtime identity, configuration revision, provider context, measurements and verification result associated with an Engine observation.

The ledger supports:

- Versioned evidence records.
- SHA-256 hash-chain integrity.
- Ed25519 signatures for protocol v2.
- Historical HMAC-SHA256 verification for protocol v1 records.
- Local verification using the Engine verifier.
- JSON evidence export for retention and review.

The Engine signing private key remains on the customer host. The corresponding public key is registered for signature verification.

## Evidence workflow

1. Configure the Engine attestation signing identity and protected ledger path.
2. Start the Engine with its enrolled node identity.
3. Allow the runtime to produce evidence records for the active configuration and provider state.
4. Run the local verifier against the ledger and signing identity.
5. Export the verified evidence as JSON for the required retention system.
6. When Cloud ingestion is configured, send the signed evidence through the authenticated ingestion endpoint.
7. Review the node identity, evidence timestamp, signature result and ledger integrity in the Attest workspace.

## Hosted audit exports

Cloud audit exports deliver persisted organization audit events to:

| Destination | Delivery format |
|---|---|
| Datadog Logs | Datadog Logs intake |
| Splunk | HTTP Event Collector (HEC) |
| Amazon S3 | Object delivery to the configured bucket |

The Cloud export workflow provides destination configuration, delivery history, retry state and manual retry for failed deliveries. Destination setup includes endpoint or bucket details, authentication material, event selection and delivery status.

## Operational workflow

1. Configure the external destination in the Cloud Audit Exports workspace.
2. Validate the destination credentials and connection.
3. Select the audit event categories to export.
4. Enable delivery and inspect the first delivery record.
5. Confirm receipt in the destination service.
6. Monitor delivery history and retry transient failures.
7. Retain Engine evidence and Cloud audit exports under the organization's retention policy.

## Verification commands

From the Engine repository root:

```bash
cargo test -p proxima-engine attestation
cargo test -p proxima-engine isolation_assurance
```

Use the documented local verifier to validate the ledger signature and hash chain. Preserve the Engine commit, node identity, evidence digest and verification result with each exported record.

## Related documentation

- [Engine architecture](ARCHITECTURE.md)
- [Node enrollment](NODE_ENROLLMENT.md)
- [Verification and CLI](VERIFICATION.md)
- [Security architecture](SECURITY.md)
- [Cloud-to-Engine runtime lifecycle](CLOUD_ENGINE_RUNTIME_LIFECYCLE.md)

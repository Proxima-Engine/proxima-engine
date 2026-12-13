
## Engine runtime integration

Cloud-delivered verified Google Cloud and Microsoft Entra bindings are stored in a private local registry. PostgreSQL startup accepts a separate `proxima_workload_identity_token` parameter (or `-c proxima_workload_identity_token=...` in `options`), validates the token against the exact tenant-bound binding and provider JWKS, and strips the credential before forwarding to PostgreSQL. AWS IAM uses a signed STS `GetCallerIdentity` attestation from the Engine node; pending registrations remain disabled until the Cloud verifies the exact IAM role.

This integration currently applies OIDC token validation to the PostgreSQL protocol path only. Do not infer equivalent OIDC validation for the other eleven provider runtimes. Secret-manager references are not yet resolved by the Engine.

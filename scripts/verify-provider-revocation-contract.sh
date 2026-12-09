#!/usr/bin/env bash
set -euo pipefail
# Static contract coverage complements provider-specific unit and live-server tests.
grep -Fq 'revoke_fingerprint' crates/proxima-engine/src/session_registry.rs
grep -Fq 'DROP USER IF EXISTS' crates/proxima-engine/src/mysql_runtime.rs
grep -Fq '"dropUser"' crates/proxima-engine/src/mongodb_runtime.rs
grep -Fq 'ACL DELUSER' crates/proxima-engine/src/redis_runtime.rs
grep -Fq 'terminate_sessions_sql' crates/proxima-engine/src/sqlserver_tenant.rs
grep -Fq 'ALTER SYSTEM DISCONNECT SESSION' crates/proxima-engine/src/oracle_tenant.rs
grep -Fq 'WITH LOGIN = false' crates/proxima-engine/src/cassandra_tenant.rs
grep -Fq 'revoke_role_sessions(&self.role_name())' crates/proxima-engine/src/dynamodb_tenant.rs
grep -Fq 'aws:TokenIssueTime' crates/proxima-engine/src/dynamodb_tenant.rs
grep -Fq 'aws_deny_role_assumption_policy' crates/proxima-engine/src/dynamodb_tenant.rs
grep -Fq 'active_sessions_revoked_by_token_issue_time' crates/proxima-engine/src/native_provider_runtime.rs
grep -Fq 'revoke_tenant(&credential)' crates/proxima-engine/src/native_provider_runtime.rs
grep -Fq 'revocation_marker' crates/proxima-engine/src/sqlite_tenant.rs
grep -Fq 'NOLOGIN' crates/proxima-engine/src/native_provider_runtime.rs
echo "Provider-native revocation code contract: PASS"

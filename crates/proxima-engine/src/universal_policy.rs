//! Provider-aware universal tenant policy compiler.
//! Compiles one strict policy contract into a declarative native enforcement plan.
//! Plans are NOT executed as SQL; adapters must consume typed fields and validate target metadata.
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Postgresql,
    Mysql,
    Mariadb,
    Cockroachdb,
    Mongodb,
    Redis,
    Sqlserver,
    Sqlite,
    Oracle,
    Dynamodb,
    Cassandra,
    Elasticsearch,
    Opensearch,
}
impl Provider {
    pub fn key(self) -> &'static str {
        match self {
            Self::Postgresql => "postgresql",
            Self::Mysql => "mysql",
            Self::Mariadb => "mariadb",
            Self::Cockroachdb => "cockroachdb",
            Self::Mongodb => "mongodb",
            Self::Redis => "redis",
            Self::Sqlserver => "sqlserver",
            Self::Sqlite => "sqlite",
            Self::Oracle => "oracle",
            Self::Dynamodb => "dynamodb",
            Self::Cassandra => "cassandra",
            Self::Elasticsearch => "elasticsearch",
            Self::Opensearch => "opensearch",
        }
    }
}
impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationStrength {
    Strict,
    Standard,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPolicy {
    pub schema_version: u32,
    pub policy_id: String,
    pub version: u64,
    pub isolation: IsolationStrength,
    pub tenant_key: String,
    #[serde(default = "default_true")]
    pub deny_unbound_access: bool,
    #[serde(default = "default_true")]
    pub deny_cross_tenant_access: bool,
    #[serde(default = "default_true")]
    pub require_provider_identity: bool,
    #[serde(default)]
    pub require_session_revocation: bool,
    #[serde(default)]
    pub acknowledge_provider_limitations: bool,
    #[serde(default)]
    pub allowed_operations: Vec<String>,
}
fn default_true() -> bool {
    true
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementPlan {
    pub policy_id: String,
    pub policy_version: u64,
    pub provider: Provider,
    pub mechanism: String,
    pub isolation_boundary: String,
    pub required_capabilities: Vec<String>,
    pub required_runtime_fields: Vec<String>,
    pub limitations: Vec<String>,
    pub fail_closed: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    pub code: &'static str,
    pub message: String,
}
impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for CompileError {}
fn unsupported(message: impl Into<String>) -> CompileError {
    CompileError {
        code: "POLICY_UNSUPPORTED",
        message: message.into(),
    }
}

pub fn compile(policy: &TenantPolicy, provider: Provider) -> Result<EnforcementPlan, CompileError> {
    if policy.schema_version != 1 {
        return Err(CompileError {
            code: "POLICY_SCHEMA_UNSUPPORTED",
            message: format!("schema_version {} is not supported", policy.schema_version),
        });
    }
    if policy.policy_id.trim().is_empty()
        || policy.policy_id.len() > 128
        || policy.policy_id.chars().any(char::is_control)
        || policy.version == 0
        || policy.version > i32::MAX as u64
    {
        return Err(unsupported(
            "policy_id and a positive 32-bit version are required",
        ));
    }
    if policy.tenant_key.trim().is_empty()
        || policy.tenant_key.len() > 128
        || !policy
            .tenant_key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(unsupported(
            "tenant_key must be a non-empty safe identifier",
        ));
    }
    if !policy.deny_unbound_access
        || !policy.deny_cross_tenant_access
        || !policy.require_provider_identity
    {
        return Err(unsupported("tenant-boundary policies must deny unbound and cross-tenant access and require provider identity"));
    }
    let (mechanism,boundary,capabilities,fields,limitations):( &str,&str,Vec<&str>,Vec<&str>,Vec<&str>) = match provider {
        Provider::Postgresql => ("roles_and_row_level_security","row",vec!["tenant_context","rls_forced","non_bypass_role"],vec!["tenant_role","rls_policy","signed_tenant_context"],vec![]),
        Provider::Cockroachdb => ("roles_and_row_level_security","row",vec!["tenant_context","rls_supported_by_target_version","non_bypass_role"],vec!["tenant_role","rls_policy","signed_tenant_context"],vec!["RLS availability and behavior must be checked against the actual CockroachDB version; unsupported versions must be rejected"]),
        Provider::Mysql => ("tenant_database_and_grants","database",vec!["tenant_principal","least_privilege_grants"],vec!["tenant_database","tenant_user","grant_profile"],vec!["Row-level policies are not implied; isolation is database/principal scoped"]),
        Provider::Mariadb => ("tenant_database_and_grants","database",vec!["tenant_principal","least_privilege_grants"],vec!["tenant_database","tenant_user","grant_profile"],vec!["Row-level policies are not implied; isolation is database/principal scoped"]),
        Provider::Mongodb => ("tenant_database_roles","database_or_collection",vec!["scram_or_external_identity","least_privilege_roles"],vec!["tenant_database","tenant_user","role_actions"],vec!["Collection-level requirements need explicit role/action mapping"]),
        Provider::Redis => ("acl_user_and_key_namespace","key_namespace",vec!["tenant_acl_user","key_pattern_restriction","command_allowlist"],vec!["acl_username","key_prefix","command_allowlist"],vec!["Key namespace isolation depends on ACL key patterns and command restrictions"]),
        Provider::Sqlserver => ("tenant_database_and_security_policy","database_or_row",vec!["tenant_login","least_privilege","security_policy_when_requested"],vec!["tenant_database","tenant_login","security_policy"],vec!["Row-level security requires target-specific predicate and schema validation"]),
        Provider::Sqlite => ("private_database_file_per_tenant","file",vec!["private_file","process_boundary","filesystem_permissions"],vec!["tenant_database_file","filesystem_owner","file_permissions"],vec!["SQLite has no server-side user/role system; process and filesystem boundaries are mandatory"]),
        Provider::Oracle => ("schema_owner_and_vpd","schema_or_row",vec!["tenant_schema_owner","least_privilege_grants","vpd_when_requested"],vec!["tenant_schema","schema_owner","grant_profile"],vec!["VPD must be configured and verified separately when row-level enforcement is required"]),
        Provider::Dynamodb => ("iam_role_and_leading_keys","partition_key",vec!["tenant_scoped_role","dynamodb_leading_keys","resource_scope"],vec!["role_arn","table_arn","partition_key_condition"],vec!["IAM policy evaluation must be verified against the actual AWS principal and table"]),
        Provider::Cassandra => ("keyspace_and_role","keyspace",vec!["tenant_keyspace","tenant_role","least_privilege_permissions"],vec!["tenant_keyspace","tenant_role","permission_profile"],vec!["Keyspace-level isolation does not provide row-level tenant isolation"]),
        Provider::Elasticsearch | Provider::Opensearch => ("tenant_index_and_security_role","index",vec!["tenant_index_namespace","tenant_role","document_or_index_permissions"],vec!["tenant_index_pattern","tenant_user","role_permissions"],vec!["Index namespace isolation does not automatically imply document-level security"]),
    };
    if policy.require_session_revocation && matches!(provider, Provider::Sqlite) {
        return Err(unsupported("SQLite file isolation does not provide remote server-session revocation; use process/file lease invalidation or relax this requirement explicitly"));
    }
    if !policy.allowed_operations.is_empty()
        && policy
            .allowed_operations
            .iter()
            .any(|op| !matches!(op.as_str(), "read" | "write" | "delete" | "schema_admin"))
    {
        return Err(unsupported(
            "allowed_operations contains an unsupported operation",
        ));
    }
    if matches!(policy.isolation, IsolationStrength::Strict)
        && !limitations.is_empty()
        && !policy.acknowledge_provider_limitations
    {
        return Err(CompileError{code:"POLICY_CAPABILITY_ACK_REQUIRED",message:format!("{} has provider-specific isolation limitations; explicitly acknowledge them or choose a compatible policy",provider)});
    }
    Ok(EnforcementPlan {
        policy_id: policy.policy_id.clone(),
        policy_version: policy.version,
        provider,
        mechanism: mechanism.into(),
        isolation_boundary: boundary.into(),
        required_capabilities: capabilities.into_iter().map(str::to_owned).collect(),
        required_runtime_fields: fields.into_iter().map(str::to_owned).collect(),
        limitations: limitations.into_iter().map(str::to_owned).collect(),
        fail_closed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> TenantPolicy {
        TenantPolicy {
            schema_version: 1,
            policy_id: "baseline".into(),
            version: 1,
            isolation: IsolationStrength::Strict,
            tenant_key: "tenant_id".into(),
            deny_unbound_access: true,
            deny_cross_tenant_access: true,
            require_provider_identity: true,
            require_session_revocation: false,
            acknowledge_provider_limitations: true,
            allowed_operations: vec!["read".into(), "write".into()],
        }
    }
    #[test]
    fn compiles_all_thirteen_provider_families() {
        let providers = [
            Provider::Postgresql,
            Provider::Mysql,
            Provider::Mariadb,
            Provider::Cockroachdb,
            Provider::Mongodb,
            Provider::Redis,
            Provider::Sqlserver,
            Provider::Sqlite,
            Provider::Oracle,
            Provider::Dynamodb,
            Provider::Cassandra,
            Provider::Elasticsearch,
            Provider::Opensearch,
        ];
        for p in providers {
            let plan = compile(&policy(), p).unwrap();
            assert!(plan.fail_closed);
            assert!(!plan.mechanism.is_empty());
        }
    }
    #[test]
    fn opensearch_uses_search_isolation_profile() {
        assert_eq!(
            compile(&policy(), Provider::Opensearch)
                .unwrap()
                .isolation_boundary,
            "index"
        );
    }
    #[test]
    fn rejects_weakening_the_tenant_boundary() {
        let mut p = policy();
        p.deny_cross_tenant_access = false;
        assert_eq!(
            compile(&p, Provider::Postgresql).unwrap_err().code,
            "POLICY_UNSUPPORTED"
        );
    }
    #[test]
    fn rejects_unknown_schema_and_empty_tenant_key() {
        let mut p = policy();
        p.schema_version = 2;
        assert_eq!(
            compile(&p, Provider::Postgresql).unwrap_err().code,
            "POLICY_SCHEMA_UNSUPPORTED"
        );
        p = policy();
        p.tenant_key.clear();
        assert!(compile(&p, Provider::Postgresql).is_err());
    }
    #[test]
    fn provider_limitations_are_explicit() {
        let p = compile(&policy(), Provider::Sqlite).unwrap();
        assert!(p.limitations.iter().any(|v| v.contains("no server-side")));
    }
    #[test]
    fn strict_policy_requires_acknowledging_provider_limitations() {
        let mut p = policy();
        p.acknowledge_provider_limitations = false;
        assert_eq!(
            compile(&p, Provider::Mysql).unwrap_err().code,
            "POLICY_CAPABILITY_ACK_REQUIRED"
        );
    }
}

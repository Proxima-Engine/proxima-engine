//! Signed Cloud policy deployment validation and node-local policy registry.
//! A deployment is not enforceable merely because its document parses.
use crate::universal_policy::{self, Provider, TenantPolicy};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SignedPolicyDeployment {
    pub deployment_id: Uuid,
    pub assignment_id: Uuid,
    pub database_target_id: Uuid,
    pub policy_version: i32,
    pub provider_key: String,
    pub status: String,
    pub document: Value,
    pub engine_plan: Value,
    pub document_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePolicyRecord {
    pub status: String,
    pub deployment_id: Uuid,
    pub assignment_id: Uuid,
    pub database_target_id: Uuid,
    pub policy_version: i32,
    pub provider_key: String,
    pub document_sha256: String,
    pub policy: TenantPolicy,
    pub plan: universal_policy::EnforcementPlan,
}
fn provider_from_key(key: &str) -> io::Result<Provider> {
    serde_json::from_value(Value::String(key.to_owned())).map_err(invalid)
}
pub fn validate_deployment(value: &Value, assignment: &Value) -> io::Result<ActivePolicyRecord> {
    let deployment: SignedPolicyDeployment =
        serde_json::from_value(value.clone()).map_err(invalid)?;
    let assignment_id = assignment
        .get("assignment_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("assignment ID missing"))?;
    let target_id = assignment
        .get("database_target_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("database target ID missing"))?;
    let provider_key = assignment
        .get("provider_key")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("provider key missing"))?;
    if deployment.assignment_id.to_string() != assignment_id
        || deployment.database_target_id.to_string() != target_id
        || deployment.provider_key != provider_key
        || deployment.policy_version < 1
        || !matches!(deployment.status.as_str(), "pending" | "failed" | "applied")
    {
        return Err(invalid(
            "policy deployment does not match its signed assignment identity",
        ));
    }
    let canonical = serde_json::to_vec(&deployment.document).map_err(invalid)?;
    let digest = hex::encode(Sha256::digest(&canonical));
    if digest != deployment.document_sha256 {
        return Err(invalid("policy document digest mismatch"));
    }
    let policy: TenantPolicy = serde_json::from_value(deployment.document).map_err(invalid)?;
    if policy.version != deployment.policy_version as u64 {
        return Err(invalid(
            "policy document version does not match deployment version",
        ));
    }
    let provider = provider_from_key(&deployment.provider_key)?;
    let plan = universal_policy::compile(&policy, provider).map_err(invalid)?;
    if deployment
        .engine_plan
        .get("policy_id")
        .and_then(Value::as_str)
        != Some(policy.policy_id.as_str())
        || deployment
            .engine_plan
            .get("policy_version")
            .and_then(Value::as_u64)
            != Some(policy.version)
        || deployment
            .engine_plan
            .get("provider")
            .and_then(Value::as_str)
            != Some(provider_key)
        || deployment
            .engine_plan
            .get("fail_closed")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(invalid(
            "signed enforcement plan does not match the compiled policy",
        ));
    }
    Ok(ActivePolicyRecord {
        status: deployment.status,
        deployment_id: deployment.deployment_id,
        assignment_id: deployment.assignment_id,
        database_target_id: deployment.database_target_id,
        policy_version: deployment.policy_version,
        provider_key: deployment.provider_key,
        document_sha256: digest,
        policy,
        plan,
    })
}
pub fn persist_registry(path: &Path, records: &[ActivePolicyRecord]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(records).map_err(invalid)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
pub fn default_registry_path() -> PathBuf {
    std::env::var_os("PROXIMA_NODE_POLICY_REGISTRY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/runtime-private/active-policy-deployments.json"))
}
/// `runtime_enforced` must only be true after the provider adapter installed and verified the policy.
pub fn signed_ack(
    record: &ActivePolicyRecord,
    node_id: Uuid,
    organization_id: Uuid,
    nonce: Uuid,
    timestamp: i64,
    status: &str,
    runtime_enforced: bool,
    error_code: Option<&str>,
    signing_key: &[u8],
) -> io::Result<Value> {
    if !matches!(status, "applied" | "failed") || (status == "applied" && !runtime_enforced) {
        return Err(invalid("invalid policy acknowledgement state"));
    }
    let canonical = format!(
        "proxima-node-policy-deployment-ack-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        node_id,
        organization_id,
        nonce,
        record.deployment_id,
        record.assignment_id,
        record.database_target_id,
        record.policy_version,
        record.provider_key,
        record.document_sha256,
        timestamp,
        status,
        if runtime_enforced {
            "enforced"
        } else {
            "not_enforced"
        },
        error_code.unwrap_or("")
    );
    let mut mac = HmacSha256::new_from_slice(signing_key).map_err(invalid)?;
    mac.update(canonical.as_bytes());
    Ok(
        serde_json::json!({"node_id":node_id,"deployment_id":record.deployment_id,"assignment_id":record.assignment_id,
        "database_target_id":record.database_target_id,"policy_version":record.policy_version,"provider_key":record.provider_key,
        "document_sha256":record.document_sha256,"timestamp":timestamp,"nonce":nonce,"status":status,
        "runtime_enforced":runtime_enforced,"error_code":error_code,"signature":hex::encode(mac.finalize().into_bytes())}),
    )
}
fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn rejects_assignment_substitution() {
        let policy = json!({"schema_version":1,"policy_id":"p","version":1,"isolation":"standard","tenant_key":"tenant_id","deny_unbound_access":true,"deny_cross_tenant_access":true,"require_provider_identity":true,"allowed_operations":["read"]});
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&policy).unwrap()));
        let id = Uuid::new_v4();
        let target = Uuid::new_v4();
        let value = json!({"deployment_id":Uuid::new_v4(),"assignment_id":id,"database_target_id":target,"policy_version":1,"provider_key":"postgresql","document":policy,"engine_plan":{"policy_id":"p","policy_version":1,"provider":"postgresql","fail_closed":true},"document_sha256":digest});
        let assignment = json!({"assignment_id":id,"database_target_id":Uuid::new_v4(),"provider_key":"postgresql"});
        assert!(validate_deployment(&value, &assignment).is_err());
    }
}
//! Signed Cloud policy deployment validation and node-local policy registry.
//! A deployment is not enforceable merely because its document parses.
use crate::universal_policy::{self, Provider, TenantPolicy};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SignedPolicyDeployment {
    pub deployment_id: Uuid,
    pub assignment_id: Uuid,
    pub database_target_id: Uuid,
    pub policy_version: i32,
    pub provider_key: String,
    pub status: String,
    pub document: Value,
    pub engine_plan: Value,
    pub document_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePolicyRecord {
    pub status: String,
    pub deployment_id: Uuid,
    pub assignment_id: Uuid,
    pub database_target_id: Uuid,
    pub policy_version: i32,
    pub provider_key: String,
    pub document_sha256: String,
    pub policy: TenantPolicy,
    pub plan: universal_policy::EnforcementPlan,
}
fn provider_from_key(key: &str) -> io::Result<Provider> {
    serde_json::from_value(Value::String(key.to_owned())).map_err(invalid)
}
pub fn validate_deployment(value: &Value, assignment: &Value) -> io::Result<ActivePolicyRecord> {
    let deployment: SignedPolicyDeployment =
        serde_json::from_value(value.clone()).map_err(invalid)?;
    let assignment_id = assignment
        .get("assignment_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("assignment ID missing"))?;
    let target_id = assignment
        .get("database_target_id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("database target ID missing"))?;
    let provider_key = assignment
        .get("provider_key")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("provider key missing"))?;
    if deployment.assignment_id.to_string() != assignment_id
        || deployment.database_target_id.to_string() != target_id
        || deployment.provider_key != provider_key
        || deployment.policy_version < 1
        || !matches!(deployment.status.as_str(), "pending" | "failed" | "applied")
    {
        return Err(invalid(
            "policy deployment does not match its signed assignment identity",
        ));
    }
    let canonical = serde_json::to_vec(&deployment.document).map_err(invalid)?;
    let digest = hex::encode(Sha256::digest(&canonical));
    if digest != deployment.document_sha256 {
        return Err(invalid("policy document digest mismatch"));
    }
    let policy: TenantPolicy = serde_json::from_value(deployment.document).map_err(invalid)?;
    if policy.version != deployment.policy_version as u64 {
        return Err(invalid(
            "policy document version does not match deployment version",
        ));
    }
    let provider = provider_from_key(&deployment.provider_key)?;
    let plan = universal_policy::compile(&policy, provider).map_err(invalid)?;
    if deployment
        .engine_plan
        .get("policy_id")
        .and_then(Value::as_str)
        != Some(policy.policy_id.as_str())
        || deployment
            .engine_plan
            .get("policy_version")
            .and_then(Value::as_u64)
            != Some(policy.version)
        || deployment
            .engine_plan
            .get("provider")
            .and_then(Value::as_str)
            != Some(provider_key)
        || deployment
            .engine_plan
            .get("fail_closed")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(invalid(
            "signed enforcement plan does not match the compiled policy",
        ));
    }
    Ok(ActivePolicyRecord {
        status: deployment.status,
        deployment_id: deployment.deployment_id,
        assignment_id: deployment.assignment_id,
        database_target_id: deployment.database_target_id,
        policy_version: deployment.policy_version,
        provider_key: deployment.provider_key,
        document_sha256: digest,
        policy,
        plan,
    })
}
pub fn persist_registry(path: &Path, records: &[ActivePolicyRecord]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(records).map_err(invalid)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(&temp, bytes)?;
    fs::rename(&temp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
pub fn default_registry_path() -> PathBuf {
    std::env::var_os("PROXIMA_NODE_POLICY_REGISTRY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/runtime-private/active-policy-deployments.json"))
}
/// `runtime_enforced` must only be true after the provider adapter installed and verified the policy.
pub fn signed_ack(
    record: &ActivePolicyRecord,
    node_id: Uuid,
    organization_id: Uuid,
    nonce: Uuid,
    timestamp: i64,
    status: &str,
    runtime_enforced: bool,
    error_code: Option<&str>,
    signing_key: &[u8],
) -> io::Result<Value> {
    if !matches!(status, "applied" | "failed") || (status == "applied" && !runtime_enforced) {
        return Err(invalid("invalid policy acknowledgement state"));
    }
    let canonical = format!(
        "proxima-node-policy-deployment-ack-v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        node_id,
        organization_id,
        nonce,
        record.deployment_id,
        record.assignment_id,
        record.database_target_id,
        record.policy_version,
        record.provider_key,
        record.document_sha256,
        timestamp,
        status,
        if runtime_enforced {
            "enforced"
        } else {
            "not_enforced"
        },
        error_code.unwrap_or("")
    );
    let mut mac = HmacSha256::new_from_slice(signing_key).map_err(invalid)?;
    mac.update(canonical.as_bytes());
    Ok(
        serde_json::json!({"node_id":node_id,"deployment_id":record.deployment_id,"assignment_id":record.assignment_id,
        "database_target_id":record.database_target_id,"policy_version":record.policy_version,"provider_key":record.provider_key,
        "document_sha256":record.document_sha256,"timestamp":timestamp,"nonce":nonce,"status":status,
        "runtime_enforced":runtime_enforced,"error_code":error_code,"signature":hex::encode(mac.finalize().into_bytes())}),
    )
}
fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn rejects_assignment_substitution() {
        let policy = json!({"schema_version":1,"policy_id":"p","version":1,"isolation":"standard","tenant_key":"tenant_id","deny_unbound_access":true,"deny_cross_tenant_access":true,"require_provider_identity":true,"allowed_operations":["read"]});
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&policy).unwrap()));
        let id = Uuid::new_v4();
        let target = Uuid::new_v4();
        let value = json!({"deployment_id":Uuid::new_v4(),"assignment_id":id,"database_target_id":target,"policy_version":1,"provider_key":"postgresql","document":policy,"engine_plan":{"policy_id":"p","policy_version":1,"provider":"postgresql","fail_closed":true},"document_sha256":digest});
        let assignment = json!({"assignment_id":id,"database_target_id":Uuid::new_v4(),"provider_key":"postgresql"});
        assert!(validate_deployment(&value, &assignment).is_err());
    }
}

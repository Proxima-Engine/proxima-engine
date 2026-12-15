//! Runtime verification of organization/tenant-bound Google and Microsoft workload identities.
//! AWS IAM workload identity is verified by the Engine node's signed STS GetCallerIdentity proof.
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;
static JWKS_CACHE: OnceLock<RwLock<HashMap<String, (Instant, Value)>>> = OnceLock::new();

fn cache() -> &'static RwLock<HashMap<String, (Instant, Value)>> {
    JWKS_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn default_registry_path() -> PathBuf {
    if let Some(path) = std::env::var_os("PROXIMA_WORKLOAD_IDENTITY_BINDINGS_PATH") {
        return PathBuf::from(path);
    }
    let identity = std::env::var_os("PROXIMA_NODE_IDENTITY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("data/node-identity.json"));
    identity
        .parent()
        .unwrap_or_else(|| Path::new("data"))
        .join("workload-identity-bindings.json")
}

pub fn store_registry(bindings: &Value, path: &Path) -> Result<(), String> {
    let values = bindings
        .as_array()
        .ok_or("workload identity bindings must be an array")?;
    if values.len() > 10_000 {
        return Err("workload identity registry exceeds 10000 bindings".into());
    }
    let mut seen = std::collections::HashSet::new();
    for binding in values {
        let id = binding
            .get("binding_id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or("workload identity binding_id is missing")?;
        if !seen.insert(id.to_owned()) {
            return Err("duplicate workload identity binding_id".into());
        }
        let tenant = binding
            .get("tenant_id")
            .and_then(Value::as_str)
            .filter(|v| uuid::Uuid::parse_str(v).is_ok())
            .ok_or("workload identity tenant_id is invalid")?;
        let _ = tenant;
        let provider = binding
            .get("provider_key")
            .and_then(Value::as_str)
            .ok_or("workload identity provider_key is missing")?;
        if !matches!(provider, "google-cloud" | "aws-iam" | "microsoft-entra") {
            return Err("unsupported workload identity provider".into());
        }
        let status = binding
            .get("verification_status")
            .and_then(Value::as_str)
            .ok_or("workload identity verification_status is missing")?;
        if !matches!(status, "verified" | "pending") {
            return Err("invalid workload identity verification_status".into());
        }
        if provider != "aws-iam" && status == "pending" {
            return Err("unverified OIDC workload identity cannot be distributed as an authorization candidate".into());
        }
        if provider == "google-cloud" {
            let issuer = binding
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let audience = binding
                .get("audience")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let subject = binding
                .get("subject")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if issuer != "https://accounts.google.com"
                || audience.is_empty()
                || !subject.ends_with(".iam.gserviceaccount.com")
            {
                return Err("invalid Google workload identity registration".into());
            }
        }
        if provider == "microsoft-entra" {
            let tenant = binding
                .get("provider_tenant_id")
                .and_then(Value::as_str)
                .ok_or("Entra directory tenant is missing")?;
            let subject = binding
                .get("subject")
                .and_then(Value::as_str)
                .ok_or("Entra object ID is missing")?;
            let issuer = binding
                .get("issuer")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let expected = format!("https://login.microsoftonline.com/{tenant}/v2.0");
            if uuid::Uuid::parse_str(tenant).is_err()
                || uuid::Uuid::parse_str(subject).is_err()
                || issuer != expected
                || binding
                    .get("audience")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .is_empty()
            {
                return Err("invalid Microsoft Entra workload identity registration".into());
            }
        }
        if provider == "aws-iam" {
            let arn = binding
                .get("principal_arn")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !arn.starts_with("arn:aws:iam::") || !arn.contains(":role/") || arn.contains('*') {
                return Err("invalid AWS IAM role registration".into());
            }
        }
        if let Some(manager) = binding.get("secret_manager").and_then(Value::as_str) {
            if !matches!(
                manager,
                "aws-secrets-manager"
                    | "google-secret-manager"
                    | "azure-key-vault"
                    | "hashicorp-vault"
            ) {
                return Err("unsupported workload identity secret manager".into());
            }
            if binding
                .get("secret_reference")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .is_empty()
            {
                return Err("secret manager reference is missing".into());
            }
        }
    }
    let bytes = serde_json::to_vec(bindings).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_REGISTRY_BYTES {
        return Err("workload identity registry exceeds 1 MiB".into());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, bytes).map_err(|e| e.to_string())?;
    set_private_permissions(&temporary).map_err(|e| e.to_string())?;
    std::fs::rename(&temporary, path).map_err(|e| e.to_string())?;
    set_private_permissions(path).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}
#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

async fn jwks(url: &str) -> Result<Value, String> {
    if let Some((at, value)) = cache().read().await.get(url) {
        if at.elapsed() < Duration::from_secs(600) {
            return Ok(value.clone());
        }
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let value: Value = client
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if !value
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty())
    {
        return Err("provider JWKS contains no keys".into());
    }
    cache()
        .write()
        .await
        .insert(url.to_owned(), (Instant::now(), value.clone()));
    Ok(value)
}

async fn verify_oidc_binding(binding: &Value, token: &str, now: u64) -> Result<(), String> {
    if token.is_empty() || token.len() > 32 * 1024 {
        return Err("workload identity token is missing or exceeds 32 KiB".into());
    }
    let provider = binding
        .get("provider_key")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let issuer = binding
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or("registered issuer missing")?;
    let audience = binding
        .get("audience")
        .and_then(Value::as_str)
        .ok_or("registered audience missing")?;
    let url = match provider {
        "google-cloud" => "https://www.googleapis.com/oauth2/v3/certs".to_owned(),
        "microsoft-entra" => {
            let tenant = binding
                .get("provider_tenant_id")
                .and_then(Value::as_str)
                .ok_or("Entra directory tenant missing")?;
            format!("https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys")
        }
        _ => return Err("provider does not use an OIDC workload token".into()),
    };
    let header = decode_header(token).map_err(|_| "invalid workload identity JWT header")?;
    if header.alg != Algorithm::RS256 {
        return Err("workload identity JWT must use RS256".into());
    }
    let kid = header
        .kid
        .ok_or("workload identity JWT has no key identifier")?;
    let set: JwkSet =
        serde_json::from_value(jwks(&url).await?).map_err(|_| "provider JWKS is invalid")?;
    let jwk = set
        .keys
        .iter()
        .find(|k| k.common.key_id.as_deref() == Some(kid.as_str()))
        .ok_or("workload identity signing key is not published by provider")?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| "workload identity signing key is invalid")?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[audience]);
    validation.set_issuer(&[issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    validation.validate_nbf = true;
    let claims = decode::<Value>(token, &key, &validation)
        .map_err(|_| "workload identity JWT validation failed")?
        .claims;
    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or("JWT expiry missing")?;
    let iat = claims
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or("JWT issue time missing")?;
    if exp <= now
        || iat > now.saturating_add(60)
        || now.saturating_sub(iat) > 600
        || exp.saturating_sub(iat) > 3600
    {
        return Err(
            "workload identity JWT is expired or outside the permitted freshness window".into(),
        );
    }
    if claims.get("iss").and_then(Value::as_str) != Some(issuer)
        || claims.get("aud").and_then(Value::as_str) != Some(audience)
    {
        return Err("workload identity issuer or audience mismatch".into());
    }
    match provider {
        "google-cloud" => {
            let expected = binding
                .get("subject")
                .and_then(Value::as_str)
                .ok_or("Google subject missing")?;
            if claims.get("email").and_then(Value::as_str) != Some(expected)
                || claims.get("email_verified").and_then(Value::as_bool) != Some(true)
                || claims
                    .get("sub")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .is_empty()
            {
                return Err(
                    "Google token does not prove the exact registered verified service account"
                        .into(),
                );
            }
        }
        "microsoft-entra" => {
            let expected_tid = binding
                .get("provider_tenant_id")
                .and_then(Value::as_str)
                .ok_or("Entra directory tenant missing")?;
            let expected_oid = binding
                .get("subject")
                .and_then(Value::as_str)
                .ok_or("Entra object ID missing")?;
            if claims.get("tid").and_then(Value::as_str) != Some(expected_tid)
                || claims.get("oid").and_then(Value::as_str) != Some(expected_oid)
            {
                return Err("Entra token does not match the exact registered directory tenant and object ID".into());
            }
        }
        _ => return Err("unsupported OIDC provider".into()),
    }
    Ok(())
}

/// Provider-neutral entry point used by each database adapter. Provider keys are
/// checked independently so an unknown or misspelled runtime can never silently
/// inherit another adapter's workload-identity status.

/// Resolve a tenant-specific AWS application role only when the exact Google/Entra
/// token matches the signed Cloud binding that contains that role. This is separate
/// from the Engine node's own STS GetCallerIdentity attestation.
pub async fn aws_application_role_for_tenant(
    tenant_id: &str,
    token: &str,
) -> Result<String, String> {
    let path = default_registry_path();
    if !path.exists() {
        return Err("signed workload identity registry is not loaded".into());
    }
    let metadata = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if metadata.len() > MAX_REGISTRY_BYTES {
        return Err("workload identity registry exceeds 1 MiB".into());
    }
    let max_age = std::env::var("PROXIMA_WORKLOAD_IDENTITY_REGISTRY_MAX_AGE_SECONDS")
        .ok().and_then(|value| value.parse::<u64>().ok()).filter(|value| *value > 0).unwrap_or(90);
    if metadata.modified().map_err(|e|e.to_string())?.elapsed().map_err(|e|e.to_string())?
        > Duration::from_secs(max_age) {
        return Err("signed workload identity registry is stale".into());
    }
    let bytes = std::fs::read(&path).map_err(|e|e.to_string())?;
    let registry: Value = serde_json::from_slice(&bytes).map_err(|_|"workload identity registry is invalid")?;
    let rows = registry.as_array().ok_or("workload identity registry must be an array")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|e|e.to_string())?.as_secs();
    let mut roles = std::collections::HashSet::<String>::new();
    for binding in rows {
        if binding.get("tenant_id").and_then(Value::as_str) != Some(tenant_id)
            || binding.get("verification_status").and_then(Value::as_str) != Some("verified")
            || binding.get("enabled").and_then(Value::as_bool) == Some(false)
            || !matches!(binding.get("provider_key").and_then(Value::as_str),Some("google-cloud"|"microsoft-entra")) {
            continue;
        }
        let Some(role_arn) = binding.get("aws_application_role_arn").and_then(Value::as_str) else {
            continue;
        };
        if verify_oidc_binding(binding, token, now).await.is_ok() {
            roles.insert(role_arn.to_owned());
        }
    }
    if roles.len() != 1 {
        return Err("the verified application identity must map to exactly one tenant-scoped AWS role".into());
    }
    let role = roles.into_iter().next().ok_or("tenant AWS application role is missing")?;
    let parts = role.split(':').collect::<Vec<_>>();
    if parts.len()!=6 || parts[0]!="arn" || !matches!(parts[1],"aws"|"aws-us-gov"|"aws-cn")
        || parts[2]!="iam" || parts[4].len()!=12 || !parts[4].bytes().all(|b|b.is_ascii_digit())
        || !parts[5].starts_with("role/") || parts[5].contains('*') || parts[5].len()<=5 {
        return Err("tenant AWS application role ARN is invalid".into());
    }
    Ok(role)
}


/// Return secret-manager identity settings from the exact signed binding whose
/// OIDC token was just verified. No caller-supplied role/client ID is trusted.
pub async fn secret_manager_identity_for_tenant(
    tenant_id: &str,
    token: &str,
) -> Result<Value, String> {
    let path = default_registry_path();
    if !path.exists() { return Err("signed workload identity registry is not loaded".into()); }
    let metadata = std::fs::metadata(&path).map_err(|e|e.to_string())?;
    if metadata.len()>MAX_REGISTRY_BYTES { return Err("workload identity registry exceeds 1 MiB".into()); }
    let max_age=std::env::var("PROXIMA_WORKLOAD_IDENTITY_REGISTRY_MAX_AGE_SECONDS")
        .ok().and_then(|value|value.parse::<u64>().ok()).filter(|value|*value>0).unwrap_or(90);
    if metadata.modified().map_err(|e|e.to_string())?.elapsed().map_err(|e|e.to_string())?>Duration::from_secs(max_age) {
        return Err("signed workload identity registry is stale".into());
    }
    let bytes=std::fs::read(&path).map_err(|e|e.to_string())?;
    let registry:Value=serde_json::from_slice(&bytes).map_err(|_|"workload identity registry is invalid")?;
    let rows=registry.as_array().ok_or("workload identity registry must be an array")?;
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|e|e.to_string())?.as_secs();
    let mut identities=Vec::<Value>::new();
    for binding in rows {
        if binding.get("tenant_id").and_then(Value::as_str)!=Some(tenant_id)
            || binding.get("verification_status").and_then(Value::as_str)!=Some("verified")
            || binding.get("enabled").and_then(Value::as_bool)==Some(false)
            || !matches!(binding.get("provider_key").and_then(Value::as_str),Some("google-cloud"|"microsoft-entra")) {
            continue;
        }
        if verify_oidc_binding(binding,token,now).await.is_ok() {
            let identity=binding.get("secret_manager_identity").cloned().unwrap_or_else(||json!({}));
            if !identity.is_object() { return Err("signed secret-manager identity settings are invalid".into()); }
            identities.push(identity);
        }
    }
    if identities.is_empty() { return Ok(json!({})); }
    let first=identities.remove(0);
    if identities.iter().any(|value|value!=&first) {
        return Err("multiple verified workload bindings specify conflicting secret-manager identities".into());
    }
    Ok(first)
}

pub fn enforcement_enabled(provider_key: &str) -> bool {
    let global = std::env::var("PROXIMA_WORKLOAD_IDENTITY_ENFORCEMENT")
        .map(|value| value.eq_ignore_ascii_case("true")).unwrap_or(false);
    let provider = provider_key.to_ascii_uppercase().replace('-', "_");
    let variable = format!("PROXIMA_{provider}_WORKLOAD_IDENTITY_REQUIRED");
    global || std::env::var(variable).map(|value| value.eq_ignore_ascii_case("true")).unwrap_or(false)
}

pub async fn verify_for_provider(
    provider_key: &str,
    tenant_id: &str,
    token: Option<&str>,
) -> Result<(), String> {
    const PROVIDERS: &[&str] = &[
        "postgresql", "mysql", "mariadb", "cockroachdb", "mongodb", "redis",
        "sqlserver", "sqlite", "oracle", "dynamodb", "cassandra",
        "elasticsearch", "opensearch",
    ];
    if !PROVIDERS.contains(&provider_key) {
        return Err(format!("unsupported workload identity runtime: {provider_key}"));
    }
    verify_for_tenant(tenant_id, token).await
}

/// Enforce OIDC workload identity for a tenant when a verified binding exists.
/// AWS IAM bindings are node-attested through STS and therefore do not require a client JWT.
fn missing_registry_requires_denial(token_present: bool, enforcement_configured: bool) -> bool {
    // An explicit bearer token is an opt-in to workload identity. Never treat a
    // missing registry as permission to bypass verification, even when global
    // enforcement has not been enabled for legacy password-authenticated tenants.
    token_present || enforcement_configured
}

pub async fn verify_for_tenant(tenant_id: &str, token: Option<&str>) -> Result<(), String> {
    let path = default_registry_path();
    if !path.exists() {
        let enforcement_configured = std::env::var("PROXIMA_NODE_HEARTBEAT_URL").is_ok()
            || std::env::var("PROXIMA_WORKLOAD_IDENTITY_ENFORCEMENT")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
        return if missing_registry_requires_denial(token.is_some(), enforcement_configured) {
            Err("workload identity registry has not been loaded; identity-authenticated sessions are blocked".into())
        } else {
            Ok(())
        };
    }
    let metadata = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if metadata.len() > MAX_REGISTRY_BYTES {
        return Err("workload identity registry exceeds 1 MiB".into());
    }
    let max_age = std::env::var("PROXIMA_WORKLOAD_IDENTITY_REGISTRY_MAX_AGE_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(90);
    let modified = metadata.modified().map_err(|e| e.to_string())?;
    if modified.elapsed().map_err(|e| e.to_string())? > Duration::from_secs(max_age) {
        return Err(
            "signed workload identity registry is stale; new tenant sessions are blocked".into(),
        );
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let bindings: Value =
        serde_json::from_slice(&bytes).map_err(|_| "workload identity registry is invalid")?;
    let rows = bindings
        .as_array()
        .ok_or("workload identity registry must be an array")?;
    let enforcement_configured = std::env::var("PROXIMA_NODE_HEARTBEAT_URL").is_ok()
        || std::env::var("PROXIMA_WORKLOAD_IDENTITY_ENFORCEMENT")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let matching: Vec<&Value> = rows.iter().filter(|binding| {
        binding.get("tenant_id").and_then(Value::as_str) == Some(tenant_id)
            && binding.get("enabled").and_then(Value::as_bool) != Some(false)
            && matches!(
                binding.get("provider_key").and_then(Value::as_str),
                Some("google-cloud" | "microsoft-entra")
            )
    }).collect();
    if matching.is_empty() {
        return if token.is_some() || enforcement_configured {
            Err("no registered Google Cloud or Microsoft Entra application identity exists for this tenant".into())
        } else {
            Ok(())
        };
    }
    let oidc: Vec<&Value> = matching.iter().copied().filter(|binding| {
        binding.get("verification_status").and_then(Value::as_str) == Some("verified")
    }).collect();
    if oidc.is_empty() {
        return Err("tenant workload identity is registered but not verified; admission is blocked".into());
    }
    let token = token
        .ok_or("registered OIDC workload identity requires proxima_workload_identity_token")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let mut last_error = String::from("token did not match any registered workload identity");
    for binding in oidc {
        match verify_oidc_binding(binding, token, now).await {
            Ok(()) => return Ok(()),
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_explicit_workload_token_never_bypasses_a_missing_registry() {
        assert!(missing_registry_requires_denial(true, false));
        assert!(missing_registry_requires_denial(true, true));
        assert!(missing_registry_requires_denial(false, true));
        assert!(!missing_registry_requires_denial(false, false));
    }

    #[test]
    fn rejects_unknown_or_pending_provider_binding() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bindings.json");
        let bad = serde_json::json!([{"binding_id":"x","tenant_id":"00000000-0000-0000-0000-000000000001","provider_key":"unknown","verification_status":"verified"}]);
        assert!(store_registry(&bad, &path).is_err());
        let pending = serde_json::json!([{"binding_id":"x","tenant_id":"00000000-0000-0000-0000-000000000001","provider_key":"google-cloud","issuer":"https://accounts.google.com","audience":"aud","subject":"svc@p.iam.gserviceaccount.com","verification_status":"pending"}]);
        assert!(store_registry(&pending, &path).is_err());
    }
    #[test]
    fn validates_google_and_entra_binding_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bindings.json");
        let good = serde_json::json!([
          {"binding_id":"g","tenant_id":"00000000-0000-0000-0000-000000000001","provider_key":"google-cloud","issuer":"https://accounts.google.com","audience":"aud","subject":"svc@p.iam.gserviceaccount.com","verification_status":"verified"},
          {"binding_id":"e","tenant_id":"00000000-0000-0000-0000-000000000002","provider_key":"microsoft-entra","provider_tenant_id":"00000000-0000-0000-0000-000000000003","issuer":"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000003/v2.0","audience":"api://proxima","subject":"00000000-0000-0000-0000-000000000004","verification_status":"verified"}
        ]);
        store_registry(&good, &path).unwrap();
        assert!(path.exists());
    }
}

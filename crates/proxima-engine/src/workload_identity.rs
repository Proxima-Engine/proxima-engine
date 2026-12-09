//! Provider-issued workload identity token verification.
//!
//! This module verifies Google Cloud service-account OIDC tokens and
//! Microsoft Entra workload tokens against pinned provider signing-key
//! endpoints. It returns a verified external subject only: callers must still
//! resolve the subject to a Cloud-authorized tenant binding before opening a
//! database session.

use aws_config::BehaviorVersion;
use aws_sdk_sts::Client as StsClient;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::Client;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadIdentityProvider {
    GoogleCloud,
    MicrosoftEntra { tenant_id: String },
}

#[derive(Clone, Debug)]
pub struct WorkloadIdentityExpectation {
    pub provider: WorkloadIdentityProvider,
    pub audience: String,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedWorkloadIdentity {
    pub provider: &'static str,
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub tenant_id: Option<String>,
}

#[derive(Debug)]
pub enum WorkloadIdentityError {
    InvalidConfiguration(&'static str),
    InvalidToken,
    UnsupportedAlgorithm,
    MissingKeyId,
    SigningKeyUnavailable,
    ProviderUnavailable(String),
    TenantBoundaryMismatch,
    SubjectMismatch,
}

impl std::fmt::Display for WorkloadIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(f, "invalid workload identity configuration: {message}")
            }
            Self::InvalidToken => write!(f, "workload identity token validation failed"),
            Self::UnsupportedAlgorithm => write!(f, "workload identity token must use RS256"),
            Self::MissingKeyId => {
                write!(f, "workload identity token has no signing key identifier")
            }
            Self::SigningKeyUnavailable => write!(f, "provider signing key is not available"),
            Self::ProviderUnavailable(message) => {
                write!(f, "identity provider request failed: {message}")
            }
            Self::TenantBoundaryMismatch => write!(
                f,
                "workload identity tenant boundary does not match the configured tenant"
            ),
            Self::SubjectMismatch => write!(
                f,
                "workload identity subject does not match the registered principal"
            ),
        }
    }
}
impl std::error::Error for WorkloadIdentityError {}

fn provider_endpoints(
    provider: &WorkloadIdentityProvider,
) -> Result<(&'static str, String, String, Option<String>), WorkloadIdentityError> {
    match provider {
        WorkloadIdentityProvider::GoogleCloud => Ok((
            "google-cloud",
            "https://accounts.google.com".to_string(),
            "https://www.googleapis.com/oauth2/v3/certs".to_string(),
            None,
        )),
        WorkloadIdentityProvider::MicrosoftEntra { tenant_id } => {
            if uuid::Uuid::parse_str(tenant_id).is_err() {
                return Err(WorkloadIdentityError::InvalidConfiguration(
                    "Microsoft Entra tenant ID must be a UUID",
                ));
            }
            Ok((
                "microsoft-entra",
                format!("https://login.microsoftonline.com/{tenant_id}/v2.0"),
                format!("https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"),
                Some(tenant_id.clone()),
            ))
        }
    }
}

fn decode_segment(segment: &str) -> Result<Vec<u8>, WorkloadIdentityError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| WorkloadIdentityError::InvalidToken)
}

fn verify_rs256_jwt(token: &str, jwks: &Value) -> Result<Value, WorkloadIdentityError> {
    if token.len() > 32 * 1024 {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    let mut segments = token.split('.');
    let encoded_header = segments.next().ok_or(WorkloadIdentityError::InvalidToken)?;
    let encoded_claims = segments.next().ok_or(WorkloadIdentityError::InvalidToken)?;
    let encoded_signature = segments.next().ok_or(WorkloadIdentityError::InvalidToken)?;
    if segments.next().is_some() {
        return Err(WorkloadIdentityError::InvalidToken);
    }

    let header: Value = serde_json::from_slice(&decode_segment(encoded_header)?)
        .map_err(|_| WorkloadIdentityError::InvalidToken)?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(WorkloadIdentityError::UnsupportedAlgorithm);
    }
    // This verifier does not implement critical JWT extensions or detached
    // payloads. Reject them rather than silently ignoring altered semantics.
    if header.get("crit").is_some() || header.get("b64") == Some(&Value::Bool(false)) {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(WorkloadIdentityError::MissingKeyId)?;
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(WorkloadIdentityError::SigningKeyUnavailable)?;
    let jwk = keys
        .iter()
        .find(|key| {
            key.get("kid").and_then(Value::as_str) == Some(kid)
                && key.get("kty").and_then(Value::as_str) == Some("RSA")
                && key
                    .get("use")
                    .and_then(Value::as_str)
                    .map_or(true, |usage| usage == "sig")
                && key
                    .get("alg")
                    .and_then(Value::as_str)
                    .map_or(true, |algorithm| algorithm == "RS256")
        })
        .ok_or(WorkloadIdentityError::SigningKeyUnavailable)?;
    let modulus = jwk
        .get("n")
        .and_then(Value::as_str)
        .ok_or(WorkloadIdentityError::SigningKeyUnavailable)?;
    let exponent = jwk
        .get("e")
        .and_then(Value::as_str)
        .ok_or(WorkloadIdentityError::SigningKeyUnavailable)?;
    let modulus =
        decode_segment(modulus).map_err(|_| WorkloadIdentityError::SigningKeyUnavailable)?;
    let exponent =
        decode_segment(exponent).map_err(|_| WorkloadIdentityError::SigningKeyUnavailable)?;
    let signature = decode_segment(encoded_signature)?;
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    RsaPublicKeyComponents {
        n: &modulus,
        e: &exponent,
    }
    .verify(
        &RSA_PKCS1_2048_8192_SHA256,
        signing_input.as_bytes(),
        &signature,
    )
    .map_err(|_| WorkloadIdentityError::InvalidToken)?;
    serde_json::from_slice(&decode_segment(encoded_claims)?)
        .map_err(|_| WorkloadIdentityError::InvalidToken)
}

fn validate_claims(
    claims: &Value,
    issuer: &str,
    audience: &str,
) -> Result<(), WorkloadIdentityError> {
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    let audience_matches = claims.get("aud").is_some_and(|value| {
        value.as_str() == Some(audience)
            || value
                .as_array()
                .is_some_and(|values| values.iter().any(|item| item.as_str() == Some(audience)))
    });
    if !audience_matches {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| WorkloadIdentityError::InvalidToken)?
        .as_secs() as i64;
    let expires = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(WorkloadIdentityError::InvalidToken)?;
    if expires <= now {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    if let Some(not_before) = claims.get("nbf") {
        let not_before = not_before
            .as_i64()
            .ok_or(WorkloadIdentityError::InvalidToken)?;
        if not_before > now {
            return Err(WorkloadIdentityError::InvalidToken);
        }
    }
    if claims
        .get("sub")
        .and_then(Value::as_str)
        .map_or(true, str::is_empty)
    {
        return Err(WorkloadIdentityError::InvalidToken);
    }
    Ok(())
}

/// Verify a provider-issued JWT and bind its issuer, audience, subject and
/// (for Entra) directory tenant to the registered expectation.
pub async fn verify_oidc_workload_token(
    client: &Client,
    token: &str,
    expected: &WorkloadIdentityExpectation,
) -> Result<VerifiedWorkloadIdentity, WorkloadIdentityError> {
    if expected.audience.trim().is_empty()
        || expected.subject.trim().is_empty()
        || token.trim().is_empty()
    {
        return Err(WorkloadIdentityError::InvalidConfiguration(
            "audience, subject and token are required",
        ));
    }
    let (provider_name, issuer, jwks_uri, tenant_id) = provider_endpoints(&expected.provider)?;
    let response = client
        .get(jwks_uri)
        .send()
        .await
        .map_err(|error| WorkloadIdentityError::ProviderUnavailable(error.to_string()))?;
    if !response.status().is_success() {
        return Err(WorkloadIdentityError::ProviderUnavailable(format!(
            "JWKS endpoint returned {}",
            response.status()
        )));
    }
    let jwks: Value = response
        .json()
        .await
        .map_err(|error| WorkloadIdentityError::ProviderUnavailable(error.to_string()))?;
    let claims = verify_rs256_jwt(token, &jwks)?;
    validate_claims(&claims, &issuer, &expected.audience)?;

    let subject = match &expected.provider {
        WorkloadIdentityProvider::GoogleCloud => {
            let email = claims
                .get("email")
                .and_then(Value::as_str)
                .ok_or(WorkloadIdentityError::InvalidToken)?;
            if claims.get("email_verified").and_then(Value::as_bool) != Some(true)
                || email != expected.subject
            {
                return Err(WorkloadIdentityError::SubjectMismatch);
            }
            email.to_string()
        }
        WorkloadIdentityProvider::MicrosoftEntra { .. } => {
            let subject = claims
                .get("oid")
                .and_then(Value::as_str)
                .or_else(|| claims.get("sub").and_then(Value::as_str))
                .ok_or(WorkloadIdentityError::InvalidToken)?;
            if subject != expected.subject {
                return Err(WorkloadIdentityError::SubjectMismatch);
            }
            subject.to_string()
        }
    };
    let token_tenant = claims
        .get("tid")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(expected_tenant) = tenant_id.as_deref() {
        if token_tenant.as_deref() != Some(expected_tenant) {
            return Err(WorkloadIdentityError::TenantBoundaryMismatch);
        }
    }
    Ok(VerifiedWorkloadIdentity {
        provider: provider_name,
        issuer,
        subject,
        audience: expected.audience.clone(),
        tenant_id: token_tenant,
    })
}

/// Verify the AWS principal attached to the Engine process using the AWS
/// default credential chain and STS GetCallerIdentity. This is a runtime
/// identity check; tenant-level DynamoDB permissions remain enforced by the
/// existing DynamoTenant LeadingKeys policy and role trust relationship.
pub async fn current_aws_runtime_principal() -> Result<String, WorkloadIdentityError> {
    let config = aws_config::load_defaults(BehaviorVersion::latest()).await;
    let sts = StsClient::new(&config);
    let identity = sts
        .get_caller_identity()
        .send()
        .await
        .map_err(|error| WorkloadIdentityError::ProviderUnavailable(error.to_string()))?;
    let actual = identity.arn().ok_or(WorkloadIdentityError::InvalidToken)?;
    parse_sts_assumed_role_arn(actual).ok_or(WorkloadIdentityError::InvalidToken)?;
    Ok(actual.to_owned())
}

pub fn aws_runtime_principal_matches(expected_role_arn: &str, actual_principal_arn: &str) -> bool {
    let Some((expected_account, expected_role)) = parse_iam_role_arn(expected_role_arn) else {
        return false;
    };
    let Some((actual_account, actual_role)) = parse_sts_assumed_role_arn(actual_principal_arn)
    else {
        return false;
    };
    expected_account == actual_account && expected_role == actual_role
}

pub async fn verify_aws_runtime_principal(
    expected_role_arn: &str,
) -> Result<String, WorkloadIdentityError> {
    parse_iam_role_arn(expected_role_arn).ok_or(WorkloadIdentityError::InvalidConfiguration(
        "expected AWS principal must be an IAM role ARN",
    ))?;
    let actual = current_aws_runtime_principal().await?;
    if !aws_runtime_principal_matches(expected_role_arn, &actual) {
        return Err(WorkloadIdentityError::SubjectMismatch);
    }
    Ok(actual)
}

fn parse_iam_role_arn(arn: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6
        || parts[0] != "arn"
        || parts[1] != "aws"
        || parts[2] != "iam"
        || parts[4].len() != 12
    {
        return None;
    }
    // STS GetCallerIdentity returns assumed-role/<role-name>/<session>.
    // It does not preserve IAM role paths. Accepting a path here and comparing
    // only the final segment could confuse two distinct roles in one account.
    // Fail closed until the caller can prove the full role identity.
    let role = parts[5].strip_prefix("role/")?;
    if role.is_empty() || role.contains('/') || role.contains('*') {
        return None;
    }
    Some((parts[4], role))
}

fn parse_sts_assumed_role_arn(arn: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6
        || parts[0] != "arn"
        || parts[1] != "aws"
        || parts[2] != "sts"
        || parts[4].len() != 12
    {
        return None;
    }
    let role_session = parts[5].strip_prefix("assumed-role/")?;
    let role = role_session.rsplit_once('/')?.0;
    if role.is_empty() || role.contains('*') {
        return None;
    }
    Some((parts[4], role))
}

/// A provider binding copied only from the authenticated, signed Cloud node bundle.
/// It is an authorization record, not user-supplied tenant metadata.
#[derive(Clone, Debug, Deserialize, serde::Serialize)]
pub struct WorkloadIdentityBinding {
    pub binding_id: String,
    pub provider_key: String,
    pub tenant_id: String,
    pub subject: Option<String>,
    pub principal_arn: Option<String>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    /// External identity-provider directory tenant; distinct from Agata's tenant_id.
    #[serde(default)]
    pub provider_tenant_id: Option<String>,
    #[serde(default = "default_verified_status")]
    pub verification_status: String,
    pub secret_manager: Option<String>,
    pub secret_reference: Option<String>,
}

fn default_verified_status() -> String {
    "verified".to_owned()
}

#[derive(Clone, Default)]
pub struct WorkloadIdentityRegistry {
    bindings: Arc<RwLock<Vec<WorkloadIdentityBinding>>>,
    aws_role_cache: Arc<tokio::sync::Mutex<HashMap<String, Instant>>>,
    last_refresh: Arc<RwLock<Option<Instant>>>,
}

impl WorkloadIdentityRegistry {
    /// Export the already-verified Cloud bindings for isolated local gateway children.
    /// The caller must store this snapshot in a node-private file.
    pub fn verified_snapshot_json(&self) -> Result<String, WorkloadIdentityError> {
        self.ensure_fresh()?;
        let bindings = self.bindings.read().map_err(|_| {
            WorkloadIdentityError::InvalidConfiguration("workload identity registry is unavailable")
        })?;
        let generated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WorkloadIdentityError::InvalidConfiguration("system clock is invalid"))?
            .as_secs();
        serde_json::to_string(&serde_json::json!({
            "schema_version": 1, "generated_at": generated_at, "bindings": &*bindings
        }))
        .map_err(|_| {
            WorkloadIdentityError::InvalidConfiguration(
                "could not serialize workload identity snapshot",
            )
        })
    }

    /// Load a snapshot created by the parent only after it verified the signed Cloud bundle.
    /// Reject snapshots older than the same 90-second workload-identity lease.
    pub fn replace_from_verified_snapshot(
        &self,
        snapshot: &Value,
    ) -> Result<Vec<String>, WorkloadIdentityError> {
        if snapshot.get("schema_version").and_then(Value::as_u64) != Some(1) {
            return Err(WorkloadIdentityError::InvalidConfiguration(
                "unsupported workload identity snapshot",
            ));
        }
        let generated_at = snapshot.get("generated_at").and_then(Value::as_u64).ok_or(
            WorkloadIdentityError::InvalidConfiguration(
                "workload identity snapshot timestamp is missing",
            ),
        )?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WorkloadIdentityError::InvalidConfiguration("system clock is invalid"))?
            .as_secs();
        if now.saturating_sub(generated_at) > 90 || generated_at > now.saturating_add(5) {
            return Err(WorkloadIdentityError::InvalidConfiguration(
                "workload identity snapshot lease expired",
            ));
        }
        let records = snapshot.get("bindings").and_then(Value::as_array).ok_or(
            WorkloadIdentityError::InvalidConfiguration(
                "workload identity snapshot bindings are malformed",
            ),
        )?;
        self.replace_from_signed_bundle(&serde_json::json!({"workload_identity_bindings": records}))
    }
    /// Atomically replace the active binding set after the caller has verified
    /// the Cloud bundle HMAC and node/organization identity.
    pub fn replace_from_signed_bundle(
        &self,
        bundle: &Value,
    ) -> Result<Vec<String>, WorkloadIdentityError> {
        let records = match bundle.get("workload_identity_bindings") {
            None => &[][..],
            Some(value) => value
                .as_array()
                .ok_or(WorkloadIdentityError::InvalidConfiguration(
                    "signed bundle workload identity binding list is malformed",
                ))?,
        };
        if records.len() > 10_000 {
            return Err(WorkloadIdentityError::InvalidConfiguration(
                "too many workload identity bindings",
            ));
        }
        let mut parsed = Vec::with_capacity(records.len());
        let mut ids = std::collections::HashSet::new();
        for record in records {
            let binding: WorkloadIdentityBinding =
                serde_json::from_value(record.clone()).map_err(|_| {
                    WorkloadIdentityError::InvalidConfiguration(
                        "malformed workload identity binding",
                    )
                })?;
            if uuid::Uuid::parse_str(&binding.binding_id).is_err()
                || uuid::Uuid::parse_str(&binding.tenant_id).is_err()
                || !ids.insert(binding.binding_id.clone())
            {
                return Err(WorkloadIdentityError::InvalidConfiguration(
                    "invalid or duplicate workload identity binding identifier",
                ));
            }
            match binding.provider_key.as_str() {
                "google-cloud" => {
                    if binding.issuer.as_deref() != Some("https://accounts.google.com")
                        || binding.subject.as_deref().is_none_or(str::is_empty)
                        || binding.audience.as_deref().is_none_or(str::is_empty)
                    {
                        return Err(WorkloadIdentityError::InvalidConfiguration(
                            "incomplete Google Cloud workload identity binding",
                        ));
                    }
                }
                "microsoft-entra" => {
                    if binding.issuer.as_deref().is_none_or(str::is_empty)
                        || binding.subject.as_deref().is_none_or(str::is_empty)
                        || binding.audience.as_deref().is_none_or(str::is_empty)
                        || binding
                            .provider_tenant_id
                            .as_deref()
                            .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
                    {
                        return Err(WorkloadIdentityError::InvalidConfiguration(
                            "incomplete Microsoft Entra workload identity binding",
                        ));
                    }
                }
                "aws-iam" => {
                    if binding
                        .principal_arn
                        .as_deref()
                        .and_then(parse_iam_role_arn)
                        .is_none()
                    {
                        return Err(WorkloadIdentityError::InvalidConfiguration(
                            "invalid AWS IAM workload identity role",
                        ));
                    }
                }
                _ => {
                    return Err(WorkloadIdentityError::InvalidConfiguration(
                        "unsupported workload identity provider in signed bundle",
                    ))
                }
            }
            match (
                binding.secret_manager.as_deref(),
                binding.secret_reference.as_deref(),
            ) {
                (None, None) => {}
                (Some(manager), Some(reference))
                    if matches!(
                        manager,
                        "aws-secrets-manager"
                            | "google-secret-manager"
                            | "azure-key-vault"
                            | "hashicorp-vault"
                    ) && !reference.trim().is_empty()
                        && reference.len() <= 1024
                        && !reference.chars().any(char::is_control) => {}
                _ => {
                    return Err(WorkloadIdentityError::InvalidConfiguration(
                        "invalid workload identity secret-manager reference",
                    ))
                }
            }
            if binding.verification_status == "verified" {
                parsed.push(binding);
            } else if binding.verification_status != "pending" || binding.provider_key != "aws-iam"
            {
                return Err(WorkloadIdentityError::InvalidConfiguration(
                    "unverified workload identity binding cannot be activated",
                ));
            }
        }
        let mut current = self.bindings.write().map_err(|_| {
            WorkloadIdentityError::InvalidConfiguration("workload identity registry is unavailable")
        })?;
        let incoming: std::collections::HashSet<String> = parsed
            .iter()
            .map(|binding| binding.binding_id.clone())
            .collect();
        let revoked = current
            .iter()
            .filter(|binding| !incoming.contains(&binding.binding_id))
            .map(|binding| binding.binding_id.clone())
            .collect();
        *current = parsed;
        *self.last_refresh.write().map_err(|_| {
            WorkloadIdentityError::InvalidConfiguration(
                "workload identity freshness state is unavailable",
            )
        })? = Some(Instant::now());
        Ok(revoked)
    }

    /// Resolve the optional secret attached to an already verified binding.
    /// Callers must keep the returned zeroizing value in memory and never log it.
    pub async fn resolve_secret(
        &self,
        binding_id: &str,
    ) -> Result<Option<crate::secret_manager::SecretValue>, WorkloadIdentityError> {
        self.ensure_fresh()?;
        let binding = {
            let current = self.bindings.read().map_err(|_| {
                WorkloadIdentityError::InvalidConfiguration(
                    "workload identity registry is unavailable",
                )
            })?;
            current
                .iter()
                .find(|item| item.binding_id == binding_id)
                .cloned()
                .ok_or(WorkloadIdentityError::InvalidToken)?
        };
        match (
            binding.secret_manager.as_deref(),
            binding.secret_reference.as_deref(),
        ) {
            (None, None) => Ok(None),
            (Some(manager), Some(reference)) => {
                crate::secret_manager::resolve_secret(manager, reference)
                    .await
                    .map(Some)
                    .map_err(|_| {
                        WorkloadIdentityError::ProviderUnavailable(
                            "secret manager retrieval failed".to_owned(),
                        )
                    })
            }
            _ => Err(WorkloadIdentityError::InvalidConfiguration(
                "secret manager and reference must be configured together",
            )),
        }
    }

    /// Clear active authorizations when a signed configuration cannot be applied.
    pub fn clear(&self) -> Vec<String> {
        if let Ok(mut current) = self.bindings.write() {
            let revoked = current
                .iter()
                .map(|binding| binding.binding_id.clone())
                .collect();
            current.clear();
            if let Ok(mut refreshed) = self.last_refresh.write() {
                *refreshed = None;
            }
            revoked
        } else {
            Vec::new()
        }
    }

    /// Clear and return active binding IDs if the signed Cloud configuration
    /// has not been refreshed within the required lease.
    pub fn expire_if_stale(&self, max_age: Duration) -> Vec<String> {
        let stale = self
            .last_refresh
            .read()
            .ok()
            .and_then(|refreshed| *refreshed)
            .is_some_and(|refreshed| refreshed.elapsed() > max_age);
        if stale {
            self.clear()
        } else {
            Vec::new()
        }
    }

    fn ensure_fresh(&self) -> Result<(), WorkloadIdentityError> {
        let fresh = self
            .last_refresh
            .read()
            .map_err(|_| {
                WorkloadIdentityError::InvalidConfiguration(
                    "workload identity freshness state is unavailable",
                )
            })?
            .is_some_and(|refreshed| refreshed.elapsed() <= Duration::from_secs(90));
        if fresh {
            Ok(())
        } else {
            Err(WorkloadIdentityError::InvalidToken)
        }
    }

    /// Check that a binding remains present in the latest fresh Cloud snapshot.
    /// Gateways use this between commands to terminate sessions after revocation.
    pub fn binding_is_active_for_tenant(
        &self,
        binding_id: &str,
        tenant_id: &str,
    ) -> Result<bool, WorkloadIdentityError> {
        self.ensure_fresh()?;
        let bindings = self.bindings.read().map_err(|_| {
            WorkloadIdentityError::InvalidConfiguration("workload identity registry is unavailable")
        })?;
        Ok(bindings.iter().any(|binding| {
            binding.binding_id == binding_id
                && binding.tenant_id == tenant_id
                && binding.verification_status == "verified"
        }))
    }

    /// Resolve a requested binding ID against the signed Cloud registry and
    /// prove the caller's external identity before tenant-token authorization.
    pub async fn authorize(
        &self,
        binding_id: &str,
        token: Option<&str>,
        client: &Client,
    ) -> Result<String, WorkloadIdentityError> {
        self.ensure_fresh()?;
        let binding = {
            let current = self.bindings.read().map_err(|_| {
                WorkloadIdentityError::InvalidConfiguration(
                    "workload identity registry is unavailable",
                )
            })?;
            current
                .iter()
                .find(|item| item.binding_id == binding_id)
                .cloned()
                .ok_or(WorkloadIdentityError::InvalidToken)?
        };
        match binding.provider_key.as_str() {
            "google-cloud" => {
                let expected = WorkloadIdentityExpectation {
                    provider: WorkloadIdentityProvider::GoogleCloud,
                    audience: binding.audience.clone().ok_or(
                        WorkloadIdentityError::InvalidConfiguration("Google audience is missing"),
                    )?,
                    subject: binding.subject.clone().ok_or(
                        WorkloadIdentityError::InvalidConfiguration("Google subject is missing"),
                    )?,
                };
                let verified = verify_oidc_workload_token(
                    client,
                    token.ok_or(WorkloadIdentityError::InvalidToken)?,
                    &expected,
                )
                .await?;
                if binding.issuer.as_deref() != Some(verified.issuer.as_str()) {
                    return Err(WorkloadIdentityError::InvalidToken);
                }
            }
            "microsoft-entra" => {
                // The Entra directory tenant is not the Agata tenant UUID.
                let tenant = binding.provider_tenant_id.clone().ok_or(
                    WorkloadIdentityError::InvalidConfiguration(
                        "Entra directory tenant ID is missing",
                    ),
                )?;
                let expected = WorkloadIdentityExpectation {
                    provider: WorkloadIdentityProvider::MicrosoftEntra { tenant_id: tenant },
                    audience: binding.audience.clone().ok_or(
                        WorkloadIdentityError::InvalidConfiguration("Entra audience is missing"),
                    )?,
                    subject: binding.subject.clone().ok_or(
                        WorkloadIdentityError::InvalidConfiguration("Entra subject is missing"),
                    )?,
                };
                let verified = verify_oidc_workload_token(
                    client,
                    token.ok_or(WorkloadIdentityError::InvalidToken)?,
                    &expected,
                )
                .await?;
                if binding.issuer.as_deref() != Some(verified.issuer.as_str()) {
                    return Err(WorkloadIdentityError::InvalidToken);
                }
            }
            "aws-iam" => {
                if token.is_some() {
                    return Err(WorkloadIdentityError::InvalidToken);
                }
                let role_arn = binding.principal_arn.as_deref().ok_or(
                    WorkloadIdentityError::InvalidConfiguration("AWS role ARN is missing"),
                )?;
                let cached = self
                    .aws_role_cache
                    .lock()
                    .await
                    .get(role_arn)
                    .is_some_and(|verified_at| verified_at.elapsed() <= Duration::from_secs(30));
                if !cached {
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        verify_aws_runtime_principal(role_arn),
                    )
                    .await
                    .map_err(|_| {
                        WorkloadIdentityError::ProviderUnavailable(
                            "AWS STS identity verification timed out".to_owned(),
                        )
                    })??;
                    self.aws_role_cache
                        .lock()
                        .await
                        .insert(role_arn.to_owned(), Instant::now());
                }
            }
            _ => {
                return Err(WorkloadIdentityError::InvalidConfiguration(
                    "unsupported workload identity provider",
                ))
            }
        }
        Ok(binding.tenant_id)
    }

    /// Authorize a provider identity and bind it to the tenant selected by the
    /// database gateway's already-authenticated principal. Every gateway must
    /// call this before opening or accepting an upstream database session.
    ///
    /// Comparing the tenant here prevents a valid workload binding for one
    /// tenant from being replayed through another tenant's gateway assignment.
    pub async fn authorize_for_tenant(
        &self,
        binding_id: &str,
        token: Option<&str>,
        expected_tenant_id: &str,
        client: &Client,
    ) -> Result<(), WorkloadIdentityError> {
        if uuid::Uuid::parse_str(expected_tenant_id).is_err() {
            return Err(WorkloadIdentityError::InvalidConfiguration(
                "gateway tenant identifier must be a UUID",
            ));
        }
        let authorized_tenant = self.authorize(binding_id, token, client).await?;
        if authorized_tenant != expected_tenant_id {
            return Err(WorkloadIdentityError::TenantBoundaryMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        aws_runtime_principal_matches, parse_iam_role_arn, parse_sts_assumed_role_arn,
        provider_endpoints, validate_claims, WorkloadIdentityError, WorkloadIdentityProvider,
    };
    use serde_json::json;

    #[test]
    fn google_provider_uses_pinned_google_issuer_and_jwks() {
        let (name, issuer, jwks, tenant) =
            provider_endpoints(&WorkloadIdentityProvider::GoogleCloud).unwrap();
        assert_eq!(name, "google-cloud");
        assert_eq!(issuer, "https://accounts.google.com");
        assert_eq!(jwks, "https://www.googleapis.com/oauth2/v3/certs");
        assert!(tenant.is_none());
    }

    #[test]
    fn entra_tenant_is_part_of_the_issuer_and_signing_key_endpoint() {
        let id = "00000000-0000-4000-8000-000000000001";
        let (_, issuer, jwks, tenant) =
            provider_endpoints(&WorkloadIdentityProvider::MicrosoftEntra {
                tenant_id: id.into(),
            })
            .unwrap();
        assert_eq!(
            issuer,
            format!("https://login.microsoftonline.com/{id}/v2.0")
        );
        assert_eq!(
            jwks,
            format!("https://login.microsoftonline.com/{id}/discovery/v2.0/keys")
        );
        assert_eq!(tenant.as_deref(), Some(id));
    }

    #[test]
    fn matches_iam_role_to_assumed_role_session() {
        let expected = parse_iam_role_arn("arn:aws:iam::123456789012:role/runtime").unwrap();
        let actual =
            parse_sts_assumed_role_arn("arn:aws:sts::123456789012:assumed-role/runtime/session-1")
                .unwrap();
        assert_eq!(expected, actual);
        assert!(parse_iam_role_arn("arn:aws:iam::123456789012:role/application/runtime").is_none());
    }

    #[test]
    fn aws_attestation_matches_exact_account_and_role_but_not_path_or_other_role() {
        let expected = "arn:aws:iam::123456789012:role/runtime";
        assert!(aws_runtime_principal_matches(
            expected,
            "arn:aws:sts::123456789012:assumed-role/runtime/session-1"
        ));
        assert!(!aws_runtime_principal_matches(
            expected,
            "arn:aws:sts::999999999999:assumed-role/runtime/session-1"
        ));
        assert!(!aws_runtime_principal_matches(
            expected,
            "arn:aws:sts::123456789012:assumed-role/other-role/session-1"
        ));
        assert!(!aws_runtime_principal_matches(
            "arn:aws:iam::123456789012:role/application/runtime",
            "arn:aws:sts::123456789012:assumed-role/runtime/session-1"
        ));
    }

    #[test]
    fn validates_oidc_issuer_audience_expiry_not_before_and_subject() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let valid = json!({
            "iss":"https://accounts.google.com",
            "aud":"proxima-runtime",
            "exp":now + 300,
            "nbf":now - 10,
            "sub":"service-account-subject"
        });
        assert!(validate_claims(&valid, "https://accounts.google.com", "proxima-runtime").is_ok());

        let wrong_issuer = json!({
            "iss":"https://attacker.example",
            "aud":"proxima-runtime",
            "exp":now + 300,
            "sub":"service-account-subject"
        });
        assert!(matches!(
            validate_claims(
                &wrong_issuer,
                "https://accounts.google.com",
                "proxima-runtime"
            ),
            Err(WorkloadIdentityError::InvalidToken)
        ));

        let wrong_audience = json!({
            "iss":"https://accounts.google.com",
            "aud":"another-service",
            "exp":now + 300,
            "sub":"service-account-subject"
        });
        assert!(matches!(
            validate_claims(
                &wrong_audience,
                "https://accounts.google.com",
                "proxima-runtime"
            ),
            Err(WorkloadIdentityError::InvalidToken)
        ));

        let expired = json!({
            "iss":"https://accounts.google.com",
            "aud":"proxima-runtime",
            "exp":now - 1,
            "sub":"service-account-subject"
        });
        assert!(matches!(
            validate_claims(&expired, "https://accounts.google.com", "proxima-runtime"),
            Err(WorkloadIdentityError::InvalidToken)
        ));

        let not_yet_valid = json!({
            "iss":"https://accounts.google.com",
            "aud":"proxima-runtime",
            "exp":now + 300,
            "nbf":now + 60,
            "sub":"service-account-subject"
        });
        assert!(matches!(
            validate_claims(
                &not_yet_valid,
                "https://accounts.google.com",
                "proxima-runtime"
            ),
            Err(WorkloadIdentityError::InvalidToken)
        ));

        let missing_subject = json!({
            "iss":"https://accounts.google.com",
            "aud":"proxima-runtime",
            "exp":now + 300
        });
        assert!(matches!(
            validate_claims(
                &missing_subject,
                "https://accounts.google.com",
                "proxima-runtime"
            ),
            Err(WorkloadIdentityError::InvalidToken)
        ));
    }

    #[test]
    fn rejects_malformed_entra_tenant_before_network_access() {
        let result = provider_endpoints(&WorkloadIdentityProvider::MicrosoftEntra {
            tenant_id: "common".into(),
        });
        assert!(matches!(
            result,
            Err(WorkloadIdentityError::InvalidConfiguration(_))
        ));
    }
}

#[cfg(test)]
mod registry_tests {
    use super::{WorkloadIdentityError, WorkloadIdentityRegistry};
    use reqwest::Client;
    use serde_json::json;

    fn google_binding(id: &str, tenant: &str) -> serde_json::Value {
        json!({
            "binding_id":id,
            "provider_key":"google-cloud",
            "tenant_id":tenant,
            "subject":"runtime@sample-project.iam.gserviceaccount.com",
            "principal_arn":null,
            "issuer":"https://accounts.google.com",
            "audience":"proxima-runtime"
        })
    }

    #[test]
    fn loads_only_well_formed_cloud_authorized_bindings() {
        let registry = WorkloadIdentityRegistry::default();
        let binding_id = "00000000-0000-4000-8000-000000000001";
        let tenant_id = "00000000-0000-4000-8000-000000000002";
        let bundle = json!({"workload_identity_bindings":[google_binding(binding_id, tenant_id)]});
        assert!(registry
            .replace_from_signed_bundle(&bundle)
            .unwrap()
            .is_empty());
        assert_eq!(registry.bindings.read().unwrap().len(), 1);
        assert_eq!(registry.bindings.read().unwrap()[0].tenant_id, tenant_id);
    }

    #[test]
    fn rejects_duplicate_or_untrusted_provider_bindings_without_replacing_current_state() {
        let registry = WorkloadIdentityRegistry::default();
        let id = "00000000-0000-4000-8000-000000000001";
        let tenant = "00000000-0000-4000-8000-000000000002";
        registry
            .replace_from_signed_bundle(&json!({
                "workload_identity_bindings":[google_binding(id, tenant)]
            }))
            .unwrap();

        let duplicate = json!({
            "workload_identity_bindings":[
                google_binding(id, tenant),
                google_binding(id, "00000000-0000-4000-8000-000000000003")
            ]
        });
        assert!(matches!(
            registry.replace_from_signed_bundle(&duplicate),
            Err(WorkloadIdentityError::InvalidConfiguration(_))
        ));
        assert_eq!(registry.bindings.read().unwrap().len(), 1);

        let untrusted = json!({"workload_identity_bindings":[{
            "binding_id":"00000000-0000-4000-8000-000000000004",
            "provider_key":"attacker",
            "tenant_id":tenant
        }]});
        assert!(matches!(
            registry.replace_from_signed_bundle(&untrusted),
            Err(WorkloadIdentityError::InvalidConfiguration(_))
        ));
        assert_eq!(registry.bindings.read().unwrap().len(), 1);
    }

    #[test]
    fn removed_signed_binding_ids_are_returned_for_active_session_cancellation() {
        let registry = WorkloadIdentityRegistry::default();
        let id = "00000000-0000-4000-8000-000000000001";
        let tenant = "00000000-0000-4000-8000-000000000002";
        assert!(registry
            .replace_from_signed_bundle(&json!({
                "workload_identity_bindings":[google_binding(id, tenant)]
            }))
            .unwrap()
            .is_empty());
        let revoked = registry
            .replace_from_signed_bundle(&json!({
                "workload_identity_bindings":[]
            }))
            .unwrap();
        assert_eq!(revoked, vec![id.to_owned()]);
    }

    #[test]
    fn stale_signed_identity_snapshot_clears_authorizations_and_returns_revocations() {
        let registry = WorkloadIdentityRegistry::default();
        let id = "00000000-0000-4000-8000-000000000001";
        let tenant = "00000000-0000-4000-8000-000000000002";
        registry
            .replace_from_signed_bundle(&json!({
                "workload_identity_bindings":[google_binding(id, tenant)]
            }))
            .unwrap();
        let expired = registry.expire_if_stale(std::time::Duration::ZERO);
        assert_eq!(expired, vec![id.to_owned()]);
        assert!(registry.bindings.read().unwrap().is_empty());
        assert!(registry.ensure_fresh().is_err());
    }

    #[test]
    fn verified_gateway_snapshot_round_trips_and_expires_closed() {
        let id = "00000000-0000-4000-8000-000000000021";
        let tenant = "00000000-0000-4000-8000-000000000022";
        let parent = WorkloadIdentityRegistry::default();
        parent
            .replace_from_signed_bundle(&json!({
                "workload_identity_bindings":[google_binding(id, tenant)]
            }))
            .unwrap();

        let serialized = parent.verified_snapshot_json().unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        let child = WorkloadIdentityRegistry::default();
        child.replace_from_verified_snapshot(&snapshot).unwrap();
        assert!(child.binding_is_active_for_tenant(id, tenant).unwrap());
        assert!(!child
            .binding_is_active_for_tenant(id, "00000000-0000-4000-8000-000000000023")
            .unwrap());

        let mut expired = snapshot;
        expired["generated_at"] = json!(0);
        let stale_child = WorkloadIdentityRegistry::default();
        assert!(stale_child
            .replace_from_verified_snapshot(&expired)
            .is_err());
        assert!(!stale_child
            .binding_is_active_for_tenant(id, tenant)
            .unwrap_or(false));
    }

    #[test]
    fn entra_binding_keeps_directory_tenant_separate_from_agata_tenant() {
        let registry = WorkloadIdentityRegistry::default();
        let binding_id = "00000000-0000-4000-8000-000000000011";
        let agata_tenant = "00000000-0000-4000-8000-000000000012";
        let directory_tenant = "00000000-0000-4000-8000-000000000013";
        let bundle = json!({"workload_identity_bindings":[{
            "binding_id":binding_id,"provider_key":"microsoft-entra","tenant_id":agata_tenant,
            "provider_tenant_id":directory_tenant,"subject":"00000000-0000-4000-8000-000000000014",
            "principal_arn":null,"issuer":format!("https://login.microsoftonline.com/{directory_tenant}/v2.0"),
            "audience":"api://proxima-runtime","verification_status":"verified"
        }]});
        registry.replace_from_signed_bundle(&bundle).unwrap();
        let current = registry.bindings.read().unwrap();
        assert_eq!(current[0].tenant_id, agata_tenant);
        assert_eq!(
            current[0].provider_tenant_id.as_deref(),
            Some(directory_tenant)
        );
    }

    #[test]
    fn entra_binding_without_directory_tenant_is_rejected() {
        let registry = WorkloadIdentityRegistry::default();
        let bundle = json!({"workload_identity_bindings":[{
            "binding_id":"00000000-0000-4000-8000-000000000021","provider_key":"microsoft-entra",
            "tenant_id":"00000000-0000-4000-8000-000000000022",
            "subject":"00000000-0000-4000-8000-000000000023","principal_arn":null,
            "issuer":"https://login.microsoftonline.com/00000000-0000-4000-8000-000000000024/v2.0",
            "audience":"api://proxima-runtime","verification_status":"verified"
        }]});
        assert!(matches!(
            registry.replace_from_signed_bundle(&bundle),
            Err(WorkloadIdentityError::InvalidConfiguration(_))
        ));
    }

    #[tokio::test]
    async fn unknown_binding_is_denied_before_any_provider_network_request() {
        let registry = WorkloadIdentityRegistry::default();
        let client = Client::builder().build().unwrap();
        let result = registry
            .authorize(
                "00000000-0000-4000-8000-000000000099",
                Some("untrusted-token"),
                &client,
            )
            .await;
        assert!(matches!(result, Err(WorkloadIdentityError::InvalidToken)));
    }
}

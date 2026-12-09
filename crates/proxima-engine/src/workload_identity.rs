//! Provider-issued workload identity token verification.
//!
//! This module verifies Google Cloud service-account OIDC tokens and
//! Microsoft Entra workload tokens against provider-published signing keys.
//! It deliberately returns a verified external subject only; callers must
//! still resolve the subject to a Cloud-authorized tenant binding before
//! opening a database session.

use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde_json::Value;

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
            Self::InvalidConfiguration(message) => write!(f, "invalid workload identity configuration: {message}"),
            Self::InvalidToken => write!(f, "workload identity token validation failed"),
            Self::UnsupportedAlgorithm => write!(f, "workload identity token must use RS256"),
            Self::MissingKeyId => write!(f, "workload identity token has no signing key identifier"),
            Self::SigningKeyUnavailable => write!(f, "provider signing key is not available"),
            Self::ProviderUnavailable(message) => write!(f, "identity provider request failed: {message}"),
            Self::TenantBoundaryMismatch => write!(f, "workload identity tenant boundary does not match the configured tenant"),
            Self::SubjectMismatch => write!(f, "workload identity subject does not match the registered principal"),
        }
    }
}
impl std::error::Error for WorkloadIdentityError {}

fn provider_endpoints(provider: &WorkloadIdentityProvider) -> Result<(&'static str, String, String, Option<String>), WorkloadIdentityError> {
    match provider {
        WorkloadIdentityProvider::GoogleCloud => Ok((
            "google-cloud",
            "https://accounts.google.com".to_string(),
            "https://www.googleapis.com/oauth2/v3/certs".to_string(),
            None,
        )),
        WorkloadIdentityProvider::MicrosoftEntra { tenant_id } => {
            if uuid::Uuid::parse_str(tenant_id).is_err() {
                return Err(WorkloadIdentityError::InvalidConfiguration("Microsoft Entra tenant ID must be a UUID"));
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

/// Verify a provider-issued JWT and bind its issuer, audience, subject and
/// (for Entra) directory tenant to the registered expectation.
pub async fn verify_oidc_workload_token(
    client: &Client,
    token: &str,
    expected: &WorkloadIdentityExpectation,
) -> Result<VerifiedWorkloadIdentity, WorkloadIdentityError> {
    if expected.audience.trim().is_empty() || expected.subject.trim().is_empty() || token.trim().is_empty() {
        return Err(WorkloadIdentityError::InvalidConfiguration("audience, subject and token are required"));
    }
    let (provider_name, issuer, jwks_uri, tenant_id) = provider_endpoints(&expected.provider)?;
    let header = decode_header(token).map_err(|_| WorkloadIdentityError::InvalidToken)?;
    if header.alg != Algorithm::RS256 {
        return Err(WorkloadIdentityError::UnsupportedAlgorithm);
    }
    let kid = header.kid.ok_or(WorkloadIdentityError::MissingKeyId)?;
    let response = client.get(jwks_uri).send().await
        .map_err(|error| WorkloadIdentityError::ProviderUnavailable(error.to_string()))?;
    if !response.status().is_success() {
        return Err(WorkloadIdentityError::ProviderUnavailable(format!("JWKS endpoint returned {}", response.status())));
    }
    let jwks: JwkSet = response.json().await
        .map_err(|error| WorkloadIdentityError::ProviderUnavailable(error.to_string()))?;
    let jwk = jwks.keys.iter().find(|key| key.common.key_id.as_deref() == Some(kid.as_str()))
        .ok_or(WorkloadIdentityError::SigningKeyUnavailable)?;
    let decoding_key = DecodingKey::from_jwk(jwk).map_err(|_| WorkloadIdentityError::SigningKeyUnavailable)?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[issuer.as_str()]);
    validation.set_audience(&[expected.audience.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    let data = decode::<Value>(token, &decoding_key, &validation)
        .map_err(|_| WorkloadIdentityError::InvalidToken)?;
    let claims = data.claims;
    let subject = claims.get("sub").and_then(Value::as_str)
        .ok_or(WorkloadIdentityError::InvalidToken)?.to_string();
    if subject != expected.subject {
        return Err(WorkloadIdentityError::SubjectMismatch);
    }
    let audience = claims.get("aud").and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| claims.get("aud").and_then(Value::as_array).and_then(|values| values.iter().find_map(Value::as_str)).map(str::to_string))
        .unwrap_or_else(|| expected.audience.clone());
    let token_tenant = claims.get("tid").and_then(Value::as_str).map(str::to_string);
    if let Some(expected_tenant) = tenant_id.as_deref() {
        if token_tenant.as_deref() != Some(expected_tenant) {
            return Err(WorkloadIdentityError::TenantBoundaryMismatch);
        }
    }
    Ok(VerifiedWorkloadIdentity {
        provider: provider_name,
        issuer,
        subject,
        audience,
        tenant_id: token_tenant,
    })
}

#[cfg(test)]
mod tests {
    use super::{provider_endpoints, WorkloadIdentityError, WorkloadIdentityProvider};

    #[test]
    fn google_provider_uses_pinned_google_issuer_and_jwks() {
        let (name, issuer, jwks, tenant) = provider_endpoints(&WorkloadIdentityProvider::GoogleCloud).unwrap();
        assert_eq!(name, "google-cloud");
        assert_eq!(issuer, "https://accounts.google.com");
        assert_eq!(jwks, "https://www.googleapis.com/oauth2/v3/certs");
        assert!(tenant.is_none());
    }

    #[test]
    fn entra_tenant_is_part_of_the_issuer_and_signing_key_endpoint() {
        let id = "00000000-0000-4000-8000-000000000001";
        let (_, issuer, jwks, tenant) = provider_endpoints(&WorkloadIdentityProvider::MicrosoftEntra { tenant_id: id.into() }).unwrap();
        assert_eq!(issuer, format!("https://login.microsoftonline.com/{id}/v2.0"));
        assert_eq!(jwks, format!("https://login.microsoftonline.com/{id}/discovery/v2.0/keys"));
        assert_eq!(tenant.as_deref(), Some(id));
    }

    #[test]
    fn rejects_malformed_entra_tenant_before_network_access() {
        let result = provider_endpoints(&WorkloadIdentityProvider::MicrosoftEntra { tenant_id: "common".into() });
        assert!(matches!(result, Err(WorkloadIdentityError::InvalidConfiguration(_))));
    }
}

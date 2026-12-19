//! Protected secret-manager retrieval for workload integrations.
//!
//! Secret bytes are returned only in memory and zeroized when dropped. This
//! module never logs secret material or persists provider responses.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::StreamExt;
use reqwest::{Client, Url};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretManagerError {
    InvalidReference,
    MissingRuntimeCredential,
    ProviderUnavailable,
    SecretNotFound,
    InvalidProviderResponse,
}

impl std::fmt::Display for SecretManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "secret manager operation failed: {self:?}")
    }
}
impl std::error::Error for SecretManagerError {}

pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
    version: Option<String>,
}

impl SecretValue {
    pub fn new(value: Vec<u8>, version: Option<String>) -> Self {
        Self {
            bytes: Zeroizing::new(value),
            version,
        }
    }
    pub fn expose(&self) -> &[u8] {
        self.bytes.as_slice()
    }
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

const MAX_SECRET_BYTES: usize = 1024 * 1024;

fn validate_opaque_reference(reference: &str) -> Result<(), SecretManagerError> {
    if reference.trim().is_empty()
        || reference.len() > 1024
        || reference.chars().any(char::is_control)
        || reference.contains("..")
    {
        return Err(SecretManagerError::InvalidReference);
    }
    Ok(())
}

fn parse_https_reference(reference: &str, suffix: &str) -> Result<Url, SecretManagerError> {
    validate_opaque_reference(reference)?;
    let url = Url::parse(reference).map_err(|_| SecretManagerError::InvalidReference)?;
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none_or(|host| !host.ends_with(suffix))
    {
        return Err(SecretManagerError::InvalidReference);
    }
    Ok(url)
}

async fn metadata_access_token(
    client: &Client,
    provider: &str,
) -> Result<String, SecretManagerError> {
    let response = match provider {
        "google" => client.get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
            .header("Metadata-Flavor", "Google").send().await,
        "azure" => client.get("http://169.254.169.254/metadata/identity/oauth2/token")
            .query(&[("api-version", "2018-02-01"), ("resource", "https://vault.azure.net")])
            .header("Metadata", "true").send().await,
        _ => return Err(SecretManagerError::InvalidReference),
    }.map_err(|_| SecretManagerError::ProviderUnavailable)?;
    if !response.status().is_success() {
        return Err(SecretManagerError::ProviderUnavailable);
    }
    let body: Value = response
        .json()
        .await
        .map_err(|_| SecretManagerError::InvalidProviderResponse)?;
    body.get("access_token")
        .or_else(|| body.get("token"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(SecretManagerError::MissingRuntimeCredential)
}

async fn bounded_json(response: reqwest::Response) -> Result<Value, SecretManagerError> {
    if !response.status().is_success() {
        return Err(if response.status() == reqwest::StatusCode::NOT_FOUND {
            SecretManagerError::SecretNotFound
        } else {
            SecretManagerError::ProviderUnavailable
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_SECRET_BYTES)
    {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| SecretManagerError::ProviderUnavailable)?;
        if bytes.len().saturating_add(chunk.len()) > MAX_SECRET_BYTES {
            return Err(SecretManagerError::InvalidProviderResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| SecretManagerError::InvalidProviderResponse)
}

async fn resolve_aws(reference: &str) -> Result<SecretValue, SecretManagerError> {
    validate_opaque_reference(reference)?;
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let client = aws_sdk_secretsmanager::Client::new(&config);
    let result = client
        .get_secret_value()
        .secret_id(reference)
        .send()
        .await
        .map_err(|_| SecretManagerError::ProviderUnavailable)?;
    if let Some(value) = result.secret_string() {
        if value.len() > MAX_SECRET_BYTES {
            return Err(SecretManagerError::InvalidProviderResponse);
        }
        return Ok(SecretValue::new(
            value.as_bytes().to_vec(),
            result.version_id().map(str::to_owned),
        ));
    }
    if let Some(value) = result.secret_binary() {
        let bytes = value.as_ref();
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(SecretManagerError::InvalidProviderResponse);
        }
        return Ok(SecretValue::new(
            bytes.to_vec(),
            result.version_id().map(str::to_owned),
        ));
    }
    Err(SecretManagerError::SecretNotFound)
}

async fn resolve_google(
    client: &Client,
    reference: &str,
) -> Result<SecretValue, SecretManagerError> {
    validate_opaque_reference(reference)?;
    if !reference.starts_with("projects/")
        || !reference.contains("/secrets/")
        || !reference.contains("/versions/")
    {
        return Err(SecretManagerError::InvalidReference);
    }
    let token = metadata_access_token(client, "google").await?;
    let url = format!("https://secretmanager.googleapis.com/v1/{reference}:access");
    let body = bounded_json(
        client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| SecretManagerError::ProviderUnavailable)?,
    )
    .await?;
    let encoded = body
        .pointer("/payload/data")
        .and_then(Value::as_str)
        .ok_or(SecretManagerError::InvalidProviderResponse)?;
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| SecretManagerError::InvalidProviderResponse)?;
    if decoded.len() > MAX_SECRET_BYTES {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    Ok(SecretValue::new(
        decoded,
        body.get("name").and_then(Value::as_str).map(str::to_owned),
    ))
}

async fn resolve_azure(
    client: &Client,
    reference: &str,
) -> Result<SecretValue, SecretManagerError> {
    let mut url = parse_https_reference(reference, ".vault.azure.net")?;
    if !url.path().starts_with("/secrets/") || url.query().is_some() {
        return Err(SecretManagerError::InvalidReference);
    }
    url.query_pairs_mut().append_pair("api-version", "7.4");
    let token = metadata_access_token(client, "azure").await?;
    let body = bounded_json(
        client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| SecretManagerError::ProviderUnavailable)?,
    )
    .await?;
    let value = body
        .get("value")
        .and_then(Value::as_str)
        .ok_or(SecretManagerError::InvalidProviderResponse)?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    Ok(SecretValue::new(
        value.as_bytes().to_vec(),
        body.get("id").and_then(Value::as_str).map(str::to_owned),
    ))
}

async fn resolve_vault(
    client: &Client,
    reference: &str,
) -> Result<SecretValue, SecretManagerError> {
    validate_opaque_reference(reference)?;
    let (path, field) = reference.split_once('#').unwrap_or((reference, "value"));
    if path.starts_with('/') || path.contains('?') || path.contains('#') || field.is_empty() {
        return Err(SecretManagerError::InvalidReference);
    }
    let address =
        std::env::var("VAULT_ADDR").map_err(|_| SecretManagerError::MissingRuntimeCredential)?;
    let mut base = Url::parse(&address).map_err(|_| SecretManagerError::InvalidReference)?;
    if base.scheme() != "https"
        && !base
            .host_str()
            .is_some_and(|host| host == "127.0.0.1" || host == "localhost")
    {
        return Err(SecretManagerError::InvalidReference);
    }
    base.set_path(&format!("/v1/{path}"));
    let token =
        std::env::var("VAULT_TOKEN").map_err(|_| SecretManagerError::MissingRuntimeCredential)?;
    if token.is_empty() || token.len() > 4096 {
        return Err(SecretManagerError::MissingRuntimeCredential);
    }
    let body = bounded_json(
        client
            .get(base)
            .header("X-Vault-Token", token)
            .send()
            .await
            .map_err(|_| SecretManagerError::ProviderUnavailable)?,
    )
    .await?;
    let value = body
        .pointer(&format!(
            "/data/data/{}",
            field.replace('~', "~0").replace('/', "~1")
        ))
        .and_then(Value::as_str)
        .ok_or(SecretManagerError::SecretNotFound)?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    Ok(SecretValue::new(
        value.as_bytes().to_vec(),
        body.pointer("/data/metadata/version")
            .and_then(Value::as_u64)
            .map(|version| version.to_string()),
    ))
}

/// Retrieve a secret using the host's native workload identity or Vault token.
/// The caller owns the returned zeroizing value and must not log or persist it.
pub async fn resolve_secret(
    manager: &str,
    reference: &str,
) -> Result<SecretValue, SecretManagerError> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|_| SecretManagerError::ProviderUnavailable)?;
    match manager {
        "aws-secrets-manager" => {
            tokio::time::timeout(std::time::Duration::from_secs(15), resolve_aws(reference))
                .await
                .map_err(|_| SecretManagerError::ProviderUnavailable)?
        }
        "google-secret-manager" => resolve_google(&client, reference).await,
        "azure-key-vault" => resolve_azure(&client, reference).await,
        "hashicorp-vault" => resolve_vault(&client, reference).await,
        _ => Err(SecretManagerError::InvalidReference),
    }
}


/// Resolve a credential from a binding delivered in the authenticated, signed
/// Cloud configuration. Secret-manager authentication is performed by the
/// Engine host's native identity (or the configured Vault service token);
/// the Cloud workload token is not a secret-manager credential.
pub async fn resolve_for_signed_binding(
    provider: &str,
    binding: &Value,
) -> Result<Zeroizing<String>, SecretManagerError> {
    if !matches!(provider, "mysql" | "mariadb" | "redis") {
        return Err(SecretManagerError::InvalidReference);
    }

    let tenant_id = binding
        .get("tenant_id")
        .and_then(Value::as_str)
        .filter(|value| uuid::Uuid::parse_str(value).is_ok())
        .ok_or(SecretManagerError::InvalidReference)?;
    let _ = tenant_id;

    if binding.get("enabled").and_then(Value::as_bool) != Some(true)
        || binding.get("verification_status").and_then(Value::as_str) != Some("verified")
    {
        return Err(SecretManagerError::MissingRuntimeCredential);
    }

    if let Some(scoped_provider) = binding
        .get("database_provider_key")
        .or_else(|| binding.get("runtime_provider"))
        .and_then(Value::as_str)
    {
        if scoped_provider != provider {
            return Err(SecretManagerError::InvalidReference);
        }
    }

    let manager = binding
        .get("secret_manager")
        .and_then(Value::as_str)
        .ok_or(SecretManagerError::InvalidReference)?;
    let reference = binding
        .get("secret_reference")
        .and_then(Value::as_str)
        .ok_or(SecretManagerError::InvalidReference)?;
    let secret = resolve_secret(manager, reference).await?;
    let value = String::from_utf8(secret.expose().to_vec())
        .map_err(|_| SecretManagerError::InvalidProviderResponse)?;
    if value.is_empty() {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    Ok(Zeroizing::new(value))
}


/// Resolve an optional tenant-bound database credential from the signed
/// workload identity registry. The caller must authenticate the workload
/// token before invoking this function. Provider scope is enforced when the
/// binding carries a database_provider_key or runtime_provider field.
pub async fn resolve_optional_for_tenant(
    provider: &str,
    tenant_id: &str,
    _verified_token: &str,
) -> Result<Option<Zeroizing<String>>, SecretManagerError> {
    if !matches!(provider, "mysql" | "mariadb" | "redis" | "sqlserver") {
        return Err(SecretManagerError::InvalidReference);
    }
    let path = crate::workload_identity::default_registry_path();
    if !path.exists() {
        return Ok(None);
    }
    let metadata = std::fs::metadata(&path).map_err(|_| SecretManagerError::ProviderUnavailable)?;
    if metadata.len() as usize > MAX_SECRET_BYTES {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    let bytes = std::fs::read(&path).map_err(|_| SecretManagerError::ProviderUnavailable)?;
    let registry: Value = serde_json::from_slice(&bytes)
        .map_err(|_| SecretManagerError::InvalidProviderResponse)?;
    let rows = registry.as_array().ok_or(SecretManagerError::InvalidProviderResponse)?;
    let mut selected: Option<(&str, &str)> = None;
    for binding in rows {
        if binding.get("tenant_id").and_then(Value::as_str) != Some(tenant_id) {
            continue;
        }
        let scoped_provider = binding
            .get("database_provider_key")
            .or_else(|| binding.get("runtime_provider"))
            .and_then(Value::as_str);
        if scoped_provider.is_some_and(|value| value != provider) {
            continue;
        }
        let manager = binding.get("secret_manager").and_then(Value::as_str);
        let reference = binding.get("secret_reference").and_then(Value::as_str);
        match (manager, reference) {
            (None, None) => continue,
            (Some(_), None) | (None, Some(_)) => {
                return Err(SecretManagerError::InvalidReference);
            }
            (Some(manager), Some(reference)) => {
                if binding.get("verification_status").and_then(Value::as_str) != Some("verified") {
                    return Err(SecretManagerError::MissingRuntimeCredential);
                }
                if selected.is_some() {
                    return Err(SecretManagerError::InvalidReference);
                }
                selected = Some((manager, reference));
            }
        }
    }
    let Some((manager, reference)) = selected else {
        return Ok(None);
    };
    let secret = resolve_secret(manager, reference).await?;
    let value = String::from_utf8(secret.expose().to_vec())
        .map_err(|_| SecretManagerError::InvalidProviderResponse)?;
    if value.is_empty() {
        return Err(SecretManagerError::InvalidProviderResponse);
    }
    Ok(Some(Zeroizing::new(value)))
}

#[cfg(test)]
mod tests {
    use super::{parse_https_reference, validate_opaque_reference, SecretManagerError};

    #[test]
    fn rejects_secret_reference_traversal_and_control_characters() {
        assert!(validate_opaque_reference("projects/prod/secrets/db/versions/latest").is_ok());
        assert_eq!(
            validate_opaque_reference("../secret"),
            Err(SecretManagerError::InvalidReference)
        );
        assert_eq!(
            validate_opaque_reference("secret\nvalue"),
            Err(SecretManagerError::InvalidReference)
        );
    }

    #[test]
    fn azure_reference_must_be_https_and_inside_a_key_vault_host() {
        assert!(parse_https_reference(
            "https://example.vault.azure.net/secrets/db/password",
            ".vault.azure.net"
        )
        .is_ok());
        assert!(parse_https_reference(
            "http://example.vault.azure.net/secrets/db/password",
            ".vault.azure.net"
        )
        .is_err());
        assert!(parse_https_reference(
            "https://example.attacker.test/secrets/db/password",
            ".vault.azure.net"
        )
        .is_err());
        assert!(parse_https_reference(
            "https://user@example.vault.azure.net/secrets/db/password",
            ".vault.azure.net"
        )
        .is_err());
    }
}

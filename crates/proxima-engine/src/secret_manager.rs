//! Tenant-bound retrieval for AWS Secrets Manager, Google Secret Manager,
//! Azure Key Vault and HashiCorp Vault. Secret bytes are never persisted here.
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use base64::Engine as _;
use reqwest::header::{HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc, time::{Duration, Instant, SystemTime}};
use tokio::sync::RwLock;
use zeroize::Zeroize;

const MAX_SECRET_BYTES: usize = 1024 * 1024;
const DEFAULT_TTL: Duration = Duration::from_secs(30);

pub struct ResolvedSecret {
    bytes: Vec<u8>,
    version: String,
}
impl ResolvedSecret {
    pub fn expose(&self) -> &[u8] { &self.bytes }
    pub fn version(&self) -> &str { &self.version }
}
impl Drop for ResolvedSecret {
    fn drop(&mut self) { self.bytes.zeroize(); }
}

struct CacheEntry { fetched_at: Instant, value: Arc<ResolvedSecret> }

pub struct SecretResolver {
    client: reqwest::Client,
    cache: RwLock<HashMap<String, CacheEntry>>,
    ttl: Duration,
}
impl Default for SecretResolver {
    fn default() -> Self { Self::new(DEFAULT_TTL).expect("valid default secret resolver configuration") }
}
impl SecretResolver {
    pub fn new(ttl: Duration) -> Result<Self, String> {
        if ttl.is_zero() || ttl > Duration::from_secs(300) {
            return Err("secret cache TTL must be between 1 and 300 seconds".into());
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "could not create secret-manager HTTP client")?;
        Ok(Self { client, cache: RwLock::new(HashMap::new()), ttl })
    }

    /// Validate the caller's tenant-bound OIDC assertion before retrieving a secret.
    /// The cache key includes tenant, manager and reference to prevent cross-tenant reuse.
    pub async fn resolve(
        &self, provider_key: &str, tenant_id: &str, manager: &str,
        reference: &str, workload_token: Option<&str>,
    ) -> Result<Arc<ResolvedSecret>, String> {
        let token = workload_token.ok_or("secret retrieval requires an explicit workload identity token")?;
        crate::workload_identity::verify_for_provider(provider_key, tenant_id, Some(token)).await?;
        let key = format!("{tenant_id}\0{manager}\0{reference}");
        if let Some(entry) = self.cache.read().await.get(&key) {
            if entry.fetched_at.elapsed() < self.ttl { return Ok(Arc::clone(&entry.value)); }
        }
        self.fetch_and_cache(key, tenant_id, manager, reference, workload_token).await
    }

    /// Force a fresh read after a rotation/revocation event.
    pub async fn refresh(
        &self, provider_key: &str, tenant_id: &str, manager: &str,
        reference: &str, workload_token: Option<&str>,
    ) -> Result<Arc<ResolvedSecret>, String> {
        let token = workload_token.ok_or("secret refresh requires an explicit workload identity token")?;
        crate::workload_identity::verify_for_provider(provider_key, tenant_id, Some(token)).await?;
        let key = format!("{tenant_id}\0{manager}\0{reference}");
        self.cache.write().await.remove(&key);
        self.fetch_and_cache(key, tenant_id, manager, reference, workload_token).await
    }

    pub async fn invalidate(&self, tenant_id: &str, manager: &str, reference: &str) {
        self.cache.write().await.remove(&format!("{tenant_id}\0{manager}\0{reference}"));
    }
    pub async fn invalidate_tenant(&self, tenant_id: &str) {
        let prefix = format!("{tenant_id}\0");
        self.cache.write().await.retain(|key, _| !key.starts_with(&prefix));
    }

    async fn fetch_and_cache(
        &self, key: String, tenant_id: &str, manager: &str, reference: &str, workload_token: Option<&str>,
    ) -> Result<Arc<ResolvedSecret>, String> {
        let (bytes, version) = match manager {
            "aws-secrets-manager" => self.fetch_aws(tenant_id, reference, workload_token).await?,
            "google-secret-manager" => self.fetch_google(tenant_id, reference, workload_token).await?,
            "azure-key-vault" => self.fetch_azure(tenant_id, reference, workload_token).await?,
            "hashicorp-vault" => self.fetch_vault(tenant_id, reference, workload_token).await?,
            _ => return Err(format!("unsupported secret manager: {manager}")),
        };
        if bytes.is_empty() || bytes.len() > MAX_SECRET_BYTES {
            return Err("secret value is empty or exceeds the 1 MiB limit".into());
        }
        let value = Arc::new(ResolvedSecret { bytes, version });
        self.cache.write().await.insert(key, CacheEntry {
            fetched_at: Instant::now(), value: Arc::clone(&value),
        });
        Ok(value)
    }

    async fn fetch_aws(&self, tenant_id: &str, reference: &str, workload_token: Option<&str>) -> Result<(Vec<u8>, String), String> {
        let region = aws_region_from_reference(reference)
            .or_else(|| std::env::var("AWS_REGION").ok())
            .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok())
            .ok_or("AWS Secrets Manager region is missing")?;
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new(region.clone()))
            .load()
            .await;
        let token = workload_token.ok_or("AWS Secrets Manager requires a workload identity token")?;
        let role_arn = crate::workload_identity::aws_application_role_for_tenant(tenant_id, token)
            .await?;
        let assumed = aws_sdk_sts::Client::new(&config)
            .assume_role_with_web_identity()
            .role_arn(role_arn)
            .role_session_name("agata-proxima-secret-read")
            .web_identity_token(token)
            .send()
            .await
            .map_err(|_| "AWS web-identity role exchange failed")?;
        let credentials = assumed.credentials().ok_or("AWS role exchange returned no credentials")?;
        let host = format!("secretsmanager.{region}.amazonaws.com");
        let endpoint = format!("https://{host}/");
        let body = serde_json::to_vec(&json!({"SecretId":reference}))
            .map_err(|_| "could not encode AWS Secrets Manager request")?;
        let (amz_date, date) = aws_timestamp();
        let payload_hash = hex::encode(Sha256::digest(&body));
        let canonical_headers = format!(
            "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{}\nx-amz-target:secretsmanager.GetSecretValue\n",
            credentials.session_token()
        );
        let signed_headers = "content-type;host;x-amz-date;x-amz-security-token;x-amz-target";
        let canonical_request = format!(
            "POST\n/\n\n{canonical_headers}{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date}/{region}/secretsmanager/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let mut initial_key = b"AWS4".to_vec();
        initial_key.extend_from_slice(credentials.secret_access_key().as_bytes());
        let date_key = hmac_sha256(&initial_key, date.as_bytes());
        let region_key = hmac_sha256(&date_key, region.as_bytes());
        let service_key = hmac_sha256(&region_key, b"secretsmanager");
        let signing_key = hmac_sha256(&service_key, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            credentials.access_key_id()
        );
        let request = self.client.post(&endpoint)
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-date", amz_date)
            .header("x-amz-security-token", credentials.session_token())
            .header("x-amz-target", "secretsmanager.GetSecretValue")
            .header("authorization", authorization)
            .body(body)
            .send()
            .await
            .map_err(|_| "AWS Secrets Manager request failed")?;
        let response = request;
        let status = response.status();
        let bytes = bounded_body(response).await?;
        if !status.is_success() { return Err("AWS Secrets Manager denied the secret request".into()); }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| "AWS Secrets Manager returned invalid JSON")?;
        let version = value.get("VersionId").and_then(Value::as_str).unwrap_or("AWSCURRENT").to_owned();
        if let Some(secret) = value.get("SecretString").and_then(Value::as_str) {
            Ok((secret.as_bytes().to_vec(), version))
        } else if let Some(secret) = value.get("SecretBinary").and_then(Value::as_str) {
            Ok((base64::engine::general_purpose::STANDARD.decode(secret)
                .map_err(|_| "AWS Secrets Manager returned invalid binary data")?, version))
        } else { Err("AWS Secrets Manager response contained no secret value".into()) }
    }

    async fn fetch_google(
        &self, tenant_id: &str, reference: &str, workload_token: Option<&str>,
    ) -> Result<(Vec<u8>, String), String> {
        let resource = normalize_google_reference(reference)?;
        let workload_token = workload_token.ok_or("Google Secret Manager requires a verified workload token")?;
        let identity = crate::workload_identity::secret_manager_identity_for_tenant(tenant_id, workload_token).await?;
        let node_token = match std::env::var("GOOGLE_SECRET_MANAGER_ACCESS_TOKEN") {
            Ok(value) => value,
            Err(_) => {
                let response = self.client.get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token")
                    .header("Metadata-Flavor", "Google").send().await
                    .map_err(|_| "Google metadata identity endpoint is unavailable")?;
                let status = response.status();
                let bytes = bounded_body(response).await?;
                if !status.is_success() { return Err("Google metadata identity request was denied".into()); }
                serde_json::from_slice::<Value>(&bytes).map_err(|_| "Google metadata response is invalid")?
                    .get("access_token").and_then(Value::as_str)
                    .ok_or("Google metadata response contained no access token")?.to_owned()
            }
        };
        let access_token = if let Some(service_account) = identity.get("google_service_account_email").and_then(Value::as_str) {
            if !service_account.ends_with(".iam.gserviceaccount.com") || service_account.contains(char::is_whitespace) {
                return Err("tenant Google service-account identity is invalid".into());
            }
            let url = format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{service_account}:generateAccessToken");
            let response = self.client.post(url).bearer_auth(&node_token)
                .json(&json!({"scope":["https://www.googleapis.com/auth/cloud-platform"],"lifetime":"900s"}))
                .send().await.map_err(|_| "Google service-account impersonation request failed")?;
            let status = response.status();
            let bytes = bounded_body(response).await?;
            if !status.is_success() { return Err("Google service-account impersonation was denied".into()); }
            serde_json::from_slice::<Value>(&bytes).map_err(|_| "Google IAM Credentials response is invalid")?
                .get("accessToken").and_then(Value::as_str)
                .ok_or("Google IAM Credentials response contained no access token")?.to_owned()
        } else {
            node_token
        };
        let response = self.client.get(format!("https://secretmanager.googleapis.com/v1/{resource}:access"))
            .bearer_auth(access_token).send().await.map_err(|_| "Google Secret Manager request failed")?;
        let status = response.status();
        let bytes = bounded_body(response).await?;
        if !status.is_success() { return Err("Google Secret Manager denied the secret request".into()); }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| "Google Secret Manager returned invalid JSON")?;
        let payload = value.pointer("/payload/data").and_then(Value::as_str)
            .ok_or("Google Secret Manager response contained no payload")?;
        let secret = base64::engine::general_purpose::STANDARD.decode(payload)
            .map_err(|_| "Google Secret Manager returned invalid base64 data")?;
        let version = value.get("name").and_then(Value::as_str).unwrap_or("unknown").to_owned();
        Ok((secret, version))
    }

    async fn fetch_azure(
        &self, tenant_id: &str, reference: &str, workload_token: Option<&str>,
    ) -> Result<(Vec<u8>, String), String> {
        let url = normalize_azure_reference(reference)?;
        let workload_token = workload_token.ok_or("Azure Key Vault requires a verified workload token")?;
        let identity = crate::workload_identity::secret_manager_identity_for_tenant(tenant_id, workload_token).await?;
        let token = match std::env::var("AZURE_KEY_VAULT_ACCESS_TOKEN") {
            Ok(value) => value,
            Err(_) if std::env::var("AZURE_KEY_VAULT_USE_WORKLOAD_TOKEN")
                .map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false) =>
                workload_token.to_owned(),
            Err(_) => {
                let mut metadata_url = reqwest::Url::parse("http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net")
                    .map_err(|_| "Azure managed identity URL is invalid")?;
                if let Some(client_id) = identity.get("azure_managed_identity_client_id").and_then(Value::as_str) {
                    metadata_url.query_pairs_mut().append_pair("client_id", client_id);
                }
                let response = self.client.get(metadata_url)
                    .header("Metadata", "true").send().await
                    .map_err(|_| "Azure managed identity endpoint is unavailable")?;
                let status = response.status();
                let bytes = bounded_body(response).await?;
                if !status.is_success() { return Err("Azure managed identity request was denied".into()); }
                serde_json::from_slice::<Value>(&bytes).map_err(|_| "Azure managed identity response is invalid")?
                    .get("access_token").and_then(Value::as_str)
                    .ok_or("Azure managed identity response contained no access token")?.to_owned()
            }
        };
        let response = self.client.get(url).bearer_auth(token).send().await
            .map_err(|_| "Azure Key Vault request failed")?;
        let status = response.status();
        let bytes = bounded_body(response).await?;
        if !status.is_success() { return Err("Azure Key Vault denied the secret request".into()); }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| "Azure Key Vault returned invalid JSON")?;
        let secret = value.get("value").and_then(Value::as_str).ok_or("Azure Key Vault response contained no secret value")?;
        let version = value.get("id").and_then(Value::as_str).unwrap_or("unknown")
            .rsplit('/').next().unwrap_or("unknown").to_owned();
        Ok((secret.as_bytes().to_vec(), version))
    }

    async fn fetch_vault(
        &self, tenant_id: &str, reference: &str, workload_token: Option<&str>,
    ) -> Result<(Vec<u8>, String), String> {
        let parsed = parse_vault_reference(reference)?;
        let workload_token = workload_token.ok_or("Vault requires a verified workload token")?;
        let identity = crate::workload_identity::secret_manager_identity_for_tenant(tenant_id, workload_token).await?;
        let address = std::env::var("VAULT_ADDR").map_err(|_| "VAULT_ADDR is not configured")?;
        let base = reqwest::Url::parse(&address).map_err(|_| "VAULT_ADDR is invalid")?;
        if base.scheme() != "https" && !matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "::1")) {
            return Err("Vault must use HTTPS outside loopback".into());
        }
        let role = identity.get("vault_jwt_role").and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| std::env::var("VAULT_JWT_ROLE").ok())
            .ok_or("tenant vault_jwt_role or VAULT_JWT_ROLE is required")?;
        let login_url = base.join("/v1/auth/jwt/login").map_err(|_| "Vault login URL is invalid")?;
        let login = self.client.post(login_url).json(&json!({"role":role,"jwt":workload_token}))
            .send().await.map_err(|_| "Vault JWT login request failed")?;
        let status = login.status();
        let bytes = bounded_body(login).await?;
        if !status.is_success() { return Err("Vault rejected the workload JWT".into()); }
        let token = serde_json::from_slice::<Value>(&bytes).map_err(|_| "Vault JWT login response is invalid")?
            .pointer("/auth/client_token").and_then(Value::as_str)
            .ok_or("Vault JWT login returned no client token")?.to_owned();
        let path = format!("/v1/{}/data/{}", parsed.mount, parsed.path);
        let mut url = base.join(&path).map_err(|_| "Vault secret URL is invalid")?;
        if let Some(version) = parsed.version.as_deref() { url.query_pairs_mut().append_pair("version", version); }
        let response = self.client.get(url).header("X-Vault-Token", token).send().await
            .map_err(|_| "Vault secret request failed")?;
        let status = response.status();
        let bytes = bounded_body(response).await?;
        if !status.is_success() { return Err("Vault denied the secret request".into()); }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| "Vault returned invalid JSON")?;
        let data = value.pointer("/data/data").and_then(Value::as_object).ok_or("Vault response is not a KV-v2 secret")?;
        let field = parsed.field.as_deref().unwrap_or("value");
        let secret = data.get(field).and_then(Value::as_str).ok_or("Vault KV-v2 response lacks the requested string field")?;
        let version = value.pointer("/data/metadata/version").and_then(Value::as_u64)
            .map(|v| v.to_string()).unwrap_or_else(|| "unknown".into());
        Ok((secret.as_bytes().to_vec(), version))
    }

}

async fn bounded_body(response: reqwest::Response) -> Result<Vec<u8>, String> {
    if response.content_length().is_some_and(|n| n > MAX_SECRET_BYTES as u64) {
        return Err("secret manager response exceeds 1 MiB".into());
    }
    let bytes = response.bytes().await.map_err(|_| "secret manager response could not be read")?;
    if bytes.len() > MAX_SECRET_BYTES { return Err("secret manager response exceeds 1 MiB".into()); }
    Ok(bytes.to_vec())
}
fn aws_region_from_reference(reference: &str) -> Option<String> {
    let p = reference.split(':').collect::<Vec<_>>();
    (p.len() >= 6 && p[0] == "arn" && p[2] == "secretsmanager")
        .then(|| p[3].to_owned()).filter(|v| !v.is_empty())
}
fn normalize_google_reference(reference: &str) -> Result<String, String> {
    let p = reference.split('/').collect::<Vec<_>>();
    if p.len() != 6 || p[0] != "projects" || p[2] != "secrets" || p[4] != "versions"
        || p.iter().any(|v| v.is_empty() || *v == "." || *v == "..") {
        return Err("Google reference must be projects/{project}/secrets/{secret}/versions/{version}".into());
    }
    Ok(reference.to_owned())
}
fn normalize_azure_reference(reference: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(reference).map_err(|_| "Azure Key Vault reference must be an HTTPS secret URL")?;
    if url.scheme() != "https" || !url.host_str().is_some_and(|h| h.ends_with(".vault.azure.net"))
        || !url.path().starts_with("/secrets/") {
        return Err("Azure Key Vault reference must target a vault.azure.net secret URL".into());
    }
    url.query_pairs_mut().append_pair("api-version", "7.4");
    Ok(url)
}
struct VaultReference { mount: String, path: String, version: Option<String>, field: Option<String> }
fn parse_vault_reference(reference: &str) -> Result<VaultReference, String> {
    let raw = reference.strip_prefix("vault://").ok_or("Vault reference must use vault://mount/path")?;
    let (raw, field) = match raw.split_once('#') {
        Some((p, f)) if !f.is_empty() => (p, Some(f.to_owned())),
        Some(_) => return Err("Vault field selector is empty".into()),
        None => (raw, None),
    };
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let (mount, secret_path) = path.split_once('/').ok_or("Vault reference must include mount and path")?;
    if mount.is_empty() || secret_path.is_empty() || path.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
        return Err("Vault reference contains an invalid path".into());
    }
    let version = query.strip_prefix("version=").filter(|v| !v.is_empty()).map(str::to_owned);
    if !query.is_empty() && version.is_none() { return Err("Vault reference supports only version=n".into()); }
    Ok(VaultReference { mount: mount.into(), path: secret_path.into(), version, field })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_google_secret_resource_paths() {
        assert!(normalize_google_reference("projects/demo/secrets/db/versions/7").is_ok());
        assert!(normalize_google_reference("projects/demo/secrets/../versions/latest").is_err());
    }
    #[test]
    fn restricts_azure_secret_urls_to_https_vault_hosts() {
        assert!(normalize_azure_reference("https://demo.vault.azure.net/secrets/db/version").is_ok());
        assert!(normalize_azure_reference("http://demo.vault.azure.net/secrets/db").is_err());
        assert!(normalize_azure_reference("https://evil.example/secrets/db").is_err());
    }
    #[test]
    fn parses_vault_kv_v2_references_and_rejects_traversal() {
        let v = parse_vault_reference("vault://kv/proxima/db?version=3#password").unwrap();
        assert_eq!(v.mount, "kv"); assert_eq!(v.path, "proxima/db");
        assert_eq!(v.version.as_deref(), Some("3")); assert_eq!(v.field.as_deref(), Some("password"));
        assert!(parse_vault_reference("vault://kv/../secret").is_err());
    }
}

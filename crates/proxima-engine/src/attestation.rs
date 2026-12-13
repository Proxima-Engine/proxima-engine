use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct AttestationConfig {
    pub ledger_path: PathBuf,
    pub signing_key: Option<Vec<u8>>,
    pub organization_id: String,
    pub node_id: String,
}

impl AttestationConfig {
    pub fn from_env() -> Self {
        Self {
            ledger_path: std::env::var("PROXIMA_ATTESTATION_LEDGER_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("data/proxima-attestations.jsonl")),
            signing_key: std::env::var("PROXIMA_NODE_SIGNING_KEY_HEX")
                .ok()
                .and_then(|value| hex::decode(value.trim()).ok())
                .filter(|value| value.len() == 32)
                .or_else(|| {
                    std::env::var("PROXIMA_ATTESTATION_SIGNING_KEY")
                        .ok()
                        .filter(|value| value.len() >= 32)
                        .map(String::into_bytes)
                }),
            organization_id: std::env::var("PROXIMA_ORGANIZATION_ID")
                .map(|value| safe(&value))
                .unwrap_or_else(|_| "unconfigured".into()),
            node_id: std::env::var("PROXIMA_NODE_ID")
                .map(|value| safe(&value))
                .unwrap_or_else(|_| "local-node".into()),
        }
    }
}

pub struct AttestationLedger {
    config: AttestationConfig,
    lock: Mutex<()>,
}

impl AttestationLedger {
    pub fn new(config: AttestationConfig) -> Self {
        Self {
            config,
            lock: Mutex::new(()),
        }
    }

    pub async fn append_hourly(
        &self,
        telemetry: TelemetrySummary,
        state: SecurityState,
    ) -> io::Result<String> {
        let _guard = self.lock.lock().await;
        let existing_chain = self.verify_chain_unlocked().await?;
        if !existing_chain.valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing attestation ledger failed verification; refusing to append",
            ));
        }
        if self.config.signing_key.is_none() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "a valid node or attestation signing key must be configured before signing attestations"));
        }
        let end = unix_now()?;
        let start = end.saturating_sub(3600);
        let previous_hash = previous_hash(&self.config.ledger_path).await?;
        let identity_path = std::env::var_os("PROXIMA_ATTESTATION_PRIVATE_KEY_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                self.config
                    .ledger_path
                    .with_extension("attestation-ed25519.pk8")
            });
        let identity =
            crate::attestation_identity::LocalAttestationIdentity::load_or_create(&identity_path)?;
        let public = identity.public_identity();
        let canonical = format!(
            "attestation_version=2\norganization_id={}\nnode_id={}\nepoch_timestamp_start={}\nepoch_timestamp_end={}\ntotal_processed_queries={}\nauthenticated_tenant_sessions={}\nblocked_unauthorized_violations={}\np99_latency_overhead_ms={}\nforce_rls_active={}\ntls_termination_enforced={}\ncircuit_breaker_tripped={}\nprevious_block_hash={}\n",
            safe(&self.config.organization_id), safe(&self.config.node_id), start, end,
            telemetry.total_processed_queries, telemetry.authenticated_tenant_sessions,
            telemetry.blocked_unauthorized_violations, telemetry.p99_latency_overhead_ms,
            state.force_rls_active, state.tls_termination_enforced, state.circuit_breaker_tripped, previous_hash
        );
        let digest = hex_sha256(canonical.as_bytes());
        let signature = hex::encode(identity.sign_block_hash(
            &safe(&self.config.organization_id),
            &safe(&self.config.node_id),
            &digest,
        ));
        let registration_signature = crate::attestation_identity::key_registration_signature(
            self.config.signing_key.as_deref().unwrap_or_default(),
            &safe(&self.config.organization_id),
            &safe(&self.config.node_id),
            &public.key_id,
            &public.fingerprint_sha256,
        )?;
        let mut record = serde_json::json!({
            "attestation_version": 2,
            "organization_id": self.config.organization_id,
            "node_id": self.config.node_id,
            "epoch_timestamp_start": start,
            "epoch_timestamp_end": end,
            "telemetry_summary": {
                "total_processed_queries": telemetry.total_processed_queries,
                "authenticated_tenant_sessions": telemetry.authenticated_tenant_sessions,
                "blocked_unauthorized_violations": telemetry.blocked_unauthorized_violations,
                "p99_latency_overhead_ms": telemetry.p99_latency_overhead_ms
            },
            "security_state": {
                "force_rls_active": state.force_rls_active,
                "tls_termination_enforced": state.tls_termination_enforced,
                "circuit_breaker_tripped": state.circuit_breaker_tripped
            },
            "previous_block_hash": previous_hash,
            "canonical_payload": canonical,
            "block_hash": digest,
            "block_hash_signature": signature,
            "signature_algorithm": "Ed25519",
            "signing_key_id": public.key_id,
            "attestation_public_key": public.public_key_hex,
            "key_registration_signature": registration_signature
        })
        .to_string();
        record.push('\n');
        if let Some(parent) = self.config.ledger_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.ledger_path)
            .await?;
        file.write_all(record.as_bytes()).await?;
        file.sync_all().await?;
        Ok(digest)
    }

    pub async fn pending_records(&self) -> io::Result<Vec<String>> {
        let _guard = self.lock.lock().await;
        let verification = self.verify_chain_unlocked().await?;
        if !verification.valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                verification
                    .error
                    .unwrap_or_else(|| "invalid ledger chain".into()),
            ));
        }

        let cursor = read_delivery_cursor(&self.config.ledger_path).await?;
        let content = match tokio::fs::read_to_string(&self.config.ledger_path).await {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound && cursor == "GENESIS" => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };

        let records: Vec<String> = content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect();
        let start = next_unacknowledged_index(&records, &cursor)?;
        Ok(records.into_iter().skip(start).collect())
    }

    pub async fn acknowledge_record(&self, block_hash: &str) -> io::Result<()> {
        let _guard = self.lock.lock().await;
        let verification = self.verify_chain_unlocked().await?;
        if !verification.valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                verification
                    .error
                    .unwrap_or_else(|| "invalid ledger chain".into()),
            ));
        }

        let cursor = read_delivery_cursor(&self.config.ledger_path).await?;
        let content = tokio::fs::read_to_string(&self.config.ledger_path).await?;
        let records: Vec<String> = content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect();
        let next = next_unacknowledged_index(&records, &cursor)?;
        let record = records.get(next).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no pending record to acknowledge")
        })?;

        if json_field(record, "block_hash").as_deref() != Some(block_hash) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "refusing out-of-order delivery acknowledgement",
            ));
        }

        let state_path = self.config.ledger_path.with_extension("delivery.json");
        if let Some(parent) = state_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let temp_path = state_path.with_extension("delivery.json.tmp");
        let state = serde_json::json!({"acknowledged_block_hash": block_hash});
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp_path)
            .await?;
        file.write_all(format!("{state}\n").as_bytes()).await?;
        file.sync_all().await?;
        drop(file);

        // Atomic replacement on platforms supporting rename-over-existing.
        // If replacement fails, leave the temp file and report the failure.
        #[cfg(windows)]
        {
            if tokio::fs::metadata(&state_path).await.is_ok() {
                tokio::fs::remove_file(&state_path).await?;
            }
        }
        tokio::fs::rename(&temp_path, &state_path).await?;
        Ok(())
    }
    pub async fn latest_record(&self) -> io::Result<Option<String>> {
        match tokio::fs::read_to_string(&self.config.ledger_path).await {
            Ok(content) => Ok(content.lines().last().map(str::to_owned)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn verify_chain(&self) -> io::Result<ChainVerification> {
        let _guard = self.lock.lock().await;
        self.verify_chain_unlocked().await
    }

    async fn verify_chain_unlocked(&self) -> io::Result<ChainVerification> {
        let content = match tokio::fs::read_to_string(&self.config.ledger_path).await {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(ChainVerification {
                    valid: true,
                    records: 0,
                    error: None,
                })
            }
            Err(error) => return Err(error),
        };
        let mut previous = "GENESIS".to_string();
        let mut count = 0usize;
        for (index, line) in content.lines().enumerate() {
            let expected_prev = format!("\"previous_block_hash\":\"{}\"", previous);
            if !line.contains(&expected_prev) {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("chain link mismatch at line {}", index + 1)),
                });
            }
            let Some(hash) = json_field(line, "block_hash") else {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("missing block hash at line {}", index + 1)),
                });
            };
            let Some(payload) = json_field(line, "canonical_payload") else {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("missing canonical payload at line {}", index + 1)),
                });
            };
            if hex_sha256(json_unescape(&payload).as_bytes()) != hash {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("payload hash mismatch at line {}", index + 1)),
                });
            }
            if !record_matches_payload(line, &json_unescape(&payload))
                || json_field(line, "organization_id").as_deref()
                    != Some(safe(&self.config.organization_id).as_str())
                || json_field(line, "node_id").as_deref()
                    != Some(safe(&self.config.node_id).as_str())
            {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("record fields mismatch at line {}", index + 1)),
                });
            }
            let Some(signature) = json_field(line, "block_hash_signature") else {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!("missing signature at line {}", index + 1)),
                });
            };
            let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid ledger JSON: {error}"),
                )
            })?;
            let version = value
                .get("attestation_version")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(1);
            let algorithm_valid = match value.get("signature_algorithm") {
                None if version == 1 => true, // Historical v1 records predate this field.
                Some(algorithm) if algorithm.as_str() == Some("HMAC-SHA256") => version == 1,
                Some(algorithm) if algorithm.as_str() == Some("Ed25519") => version == 2,
                _ => false,
            };
            let signature_valid = if !algorithm_valid {
                false
            } else if version == 1 {
                if let Some(key) = self.config.signing_key.as_deref() {
                    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid signing key")
                    })?;
                    mac.update(hash.as_bytes());
                    hex_bytes(&mac.finalize().into_bytes()) == signature
                } else {
                    false
                }
            } else if version == 2 {
                let public_key = value
                    .get("attestation_public_key")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|key| hex::decode(key).ok());
                let key_id = value
                    .get("signing_key_id")
                    .and_then(serde_json::Value::as_str);
                match (public_key, key_id) {
                    (Some(public_key), Some(key_id)) => {
                        let fingerprint = hex::encode(Sha256::digest(&public_key));
                        let expected_key_id = format!("ed25519-{}", &fingerprint[..24]);
                        let key_id_valid = key_id == expected_key_id;
                        let block_signature_valid = crate::attestation_identity::verify_block_hash(
                            &public_key,
                            &safe(&self.config.organization_id),
                            &safe(&self.config.node_id),
                            key_id,
                            &hash,
                            &hex::decode(&signature).unwrap_or_default(),
                        );
                        let registration_valid = if let Some(node_key) =
                            self.config.signing_key.as_deref()
                        {
                            let proof = crate::attestation_identity::key_registration_signature(
                                node_key,
                                &safe(&self.config.organization_id),
                                &safe(&self.config.node_id),
                                key_id,
                                &fingerprint,
                            )
                            .ok();
                            proof.as_deref()
                                == value
                                    .get("key_registration_signature")
                                    .and_then(serde_json::Value::as_str)
                        } else {
                            false
                        };
                        key_id_valid && block_signature_valid && registration_valid
                    }
                    _ => false,
                }
            } else {
                false
            };
            if !signature_valid {
                return Ok(ChainVerification {
                    valid: false,
                    records: count,
                    error: Some(format!(
                        "signature verification failed at line {}",
                        index + 1
                    )),
                });
            }
            previous = hash;
            count += 1;
        }
        Ok(ChainVerification {
            valid: true,
            records: count,
            error: None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TelemetrySummary {
    pub total_processed_queries: u64,
    pub authenticated_tenant_sessions: u64,
    pub blocked_unauthorized_violations: u64,
    pub p99_latency_overhead_ms: f64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SecurityState {
    pub force_rls_active: bool,
    pub tls_termination_enforced: bool,
    pub circuit_breaker_tripped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    pub valid: bool,
    pub records: usize,
    pub error: Option<String>,
}

fn next_unacknowledged_index(records: &[String], cursor: &str) -> io::Result<usize> {
    if cursor == "GENESIS" {
        return Ok(0);
    }

    records
        .iter()
        .position(|line| json_field(line, "block_hash").as_deref() == Some(cursor))
        .map(|index| index + 1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "delivery cursor does not match the signed ledger",
            )
        })
}

async fn read_delivery_cursor(ledger_path: &Path) -> io::Result<String> {
    let state_path = ledger_path.with_extension("delivery.json");
    let content = match tokio::fs::read_to_string(state_path).await {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("GENESIS".into()),
        Err(error) => return Err(error),
    };

    let value: serde_json::Value = serde_json::from_str(&content).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid delivery cursor: {error}"),
        )
    })?;

    value
        .get("acknowledged_block_hash")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "delivery cursor has no acknowledged block hash",
            )
        })
}
async fn previous_hash(path: &Path) -> io::Result<String> {
    match tokio::fs::read_to_string(path).await {
        Ok(content) => match content.lines().last() {
            Some(line) => json_field(line, "block_hash").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "last attestation ledger record has no block hash",
                )
            }),
            None => Ok("GENESIS".into()),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("GENESIS".into()),
        Err(error) => Err(error),
    }
}

fn record_matches_payload(record: &str, canonical: &str) -> bool {
    for line in canonical.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let expected = match key {
            "organization_id" | "node_id" | "previous_block_hash" => {
                format!("\"{key}\":\"{value}\"")
            }
            _ => format!("\"{key}\":{value}"),
        };
        if !record.contains(&expected) {
            return false;
        }
    }
    true
}

fn json_unescape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => output.push('\n'),
                Some('r') => output.push('\r'),
                Some('\\') => output.push('\\'),
                Some('"') => output.push('"'),
                Some(other) => {
                    output.push('\\');
                    output.push(other);
                }
                None => output.push('\\'),
            }
        } else {
            output.push(ch);
        }
    }
    output
}

fn json_field(line: &str, field: &str) -> Option<String> {
    let marker = format!("\"{field}\":\"");
    let start = line.find(&marker)? + marker.len();
    let end = line[start..].find('"')? + start;
    Some(line[start..end].to_string())
}
fn safe(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(128)
        .collect()
}

fn hex_sha256(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    hex_bytes(&digest)
}
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn unix_now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("system clock before UNIX epoch"))?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn legacy_v1_hmac_records_remain_verifiable() {
        let path =
            std::env::temp_dir().join(format!("proxima-attest-v1-{}.jsonl", std::process::id()));
        let _ = tokio::fs::remove_file(&path).await;
        let key = b"01234567890123456789012345678901";
        let canonical = concat!(
            "attestation_version=1\n",
            "organization_id=org-test\n",
            "node_id=node-test\n",
            "epoch_timestamp_start=100\n",
            "epoch_timestamp_end=200\n",
            "total_processed_queries=5\n",
            "authenticated_tenant_sessions=3\n",
            "blocked_unauthorized_violations=1\n",
            "p99_latency_overhead_ms=2.5\n",
            "force_rls_active=true\n",
            "tls_termination_enforced=true\n",
            "circuit_breaker_tripped=false\n",
            "previous_block_hash=GENESIS\n"
        );
        let hash = hex_sha256(canonical.as_bytes());
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(hash.as_bytes());
        let signature = hex_bytes(&mac.finalize().into_bytes());
        let record = serde_json::json!({
            "attestation_version": 1,
            "organization_id": "org-test",
            "node_id": "node-test",
            "epoch_timestamp_start": 100,
            "epoch_timestamp_end": 200,
            "telemetry_summary": {
                "total_processed_queries": 5,
                "authenticated_tenant_sessions": 3,
                "blocked_unauthorized_violations": 1,
                "p99_latency_overhead_ms": 2.5
            },
            "security_state": {
                "force_rls_active": true,
                "tls_termination_enforced": true,
                "circuit_breaker_tripped": false
            },
            "previous_block_hash": "GENESIS",
            "canonical_payload": canonical,
            "block_hash": hash,
            "block_hash_signature": signature
        });
        tokio::fs::write(&path, format!("{}\n", record))
            .await
            .unwrap();
        let ledger = AttestationLedger::new(AttestationConfig {
            ledger_path: path.clone(),
            signing_key: Some(key.to_vec()),
            organization_id: "org-test".into(),
            node_id: "node-test".into(),
        });
        assert_eq!(ledger.verify_chain().await.unwrap().records, 1);
        assert!(ledger.verify_chain().await.unwrap().valid);
        let _ = tokio::fs::remove_file(path).await;
    }

    #[tokio::test]
    async fn signed_records_chain_and_detect_tampering() {
        let path =
            std::env::temp_dir().join(format!("proxima-attest-{}.jsonl", std::process::id()));
        let _ = tokio::fs::remove_file(&path).await;
        let ledger = AttestationLedger::new(AttestationConfig {
            ledger_path: path.clone(),
            signing_key: Some(b"01234567890123456789012345678901".to_vec()),
            organization_id: "org-test".into(),
            node_id: "node-test".into(),
        });
        ledger
            .append_hourly(TelemetrySummary::default(), SecurityState::default())
            .await
            .unwrap();
        assert_eq!(
            ledger.verify_chain().await.unwrap(),
            ChainVerification {
                valid: true,
                records: 1,
                error: None
            }
        );
        tokio::fs::write(&path, "{\"previous_block_hash\":\"GENESIS\",\"block_hash\":\"forged\",\"block_hash_signature\":\"bad\"}\n").await.unwrap();
        assert!(!ledger.verify_chain().await.unwrap().valid);
        assert!(ledger
            .append_hourly(TelemetrySummary::default(), SecurityState::default())
            .await
            .is_err());
        let _ = tokio::fs::remove_file(path).await;
    }
    #[tokio::test]
    async fn v2_rejects_algorithm_and_key_id_metadata_tampering() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("attestations.jsonl");
        let node_key = b"01234567890123456789012345678901";
        let ledger = AttestationLedger::new(AttestationConfig {
            ledger_path: path.clone(),
            signing_key: Some(node_key.to_vec()),
            organization_id: "org-test".into(),
            node_id: "node-test".into(),
        });
        ledger
            .append_hourly(TelemetrySummary::default(), SecurityState::default())
            .await
            .unwrap();

        let original = tokio::fs::read_to_string(&path).await.unwrap();
        let record: serde_json::Value = serde_json::from_str(original.trim()).unwrap();

        let mut wrong_algorithm = record.clone();
        wrong_algorithm["signature_algorithm"] = serde_json::json!("HMAC-SHA256");
        tokio::fs::write(&path, format!("{wrong_algorithm}\n"))
            .await
            .unwrap();
        assert!(!ledger.verify_chain().await.unwrap().valid);

        let mut wrong_key_id = record;
        wrong_key_id["signing_key_id"] = serde_json::json!("ed25519-000000000000000000000000");
        tokio::fs::write(&path, format!("{wrong_key_id}\n"))
            .await
            .unwrap();
        assert!(!ledger.verify_chain().await.unwrap().valid);
    }
}

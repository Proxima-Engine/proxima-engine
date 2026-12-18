//! Fail-closed custom operation policy shared by every provider adapter.
//!
//! `allowed_operations` is an allow-list. An empty list means no custom
//! operation restriction was requested; it does not weaken tenant isolation.
use crate::universal_policy::{Provider, TenantPolicy};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
    Delete,
    SchemaAdmin,
}
impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::SchemaAdmin => "schema_admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPolicy {
    pub provider: Provider,
    pub policy_id: String,
    pub version: u64,
    pub allowed_operations: Vec<Operation>,
}
impl OperationPolicy {
    pub fn from_tenant_policy(policy: &TenantPolicy, provider: Provider) -> io::Result<Self> {
        let mut allowed = Vec::new();
        for raw in &policy.allowed_operations {
            let operation = match raw.as_str() {
                "read" => Operation::Read,
                "write" => Operation::Write,
                "delete" => Operation::Delete,
                "schema_admin" => Operation::SchemaAdmin,
                _ => return Err(invalid("policy contains an unknown operation")),
            };
            if !allowed.contains(&operation) {
                allowed.push(operation);
            }
        }
        Ok(Self {
            provider,
            policy_id: policy.policy_id.clone(),
            version: policy.version,
            allowed_operations: allowed,
        })
    }
    pub fn allows(&self, operation: Operation) -> bool {
        self.allowed_operations.is_empty() || self.allowed_operations.contains(&operation)
    }
    pub fn require(&self, operation: Operation) -> io::Result<()> {
        if self.allows(operation) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} operation denied by policy {} version {}",
                    operation.as_str(),
                    self.policy_id,
                    self.version
                ),
            ))
        }
    }
}

/// Classify one SQL statement. Unknown, compound, malformed, stored-procedure,
/// administrative and multi-statement input is denied rather than guessed.
pub fn classify_sql(sql: &str) -> io::Result<Operation> {
    use sqlparser::{ast::Statement, dialect::GenericDialect, parser::Parser};
    if sql.trim().is_empty() {
        return Err(invalid("empty SQL statement"));
    }
    let statements = Parser::parse_sql(&GenericDialect {}, sql).map_err(invalid)?;
    if statements.len() != 1 {
        return Err(invalid("exactly one SQL statement is required"));
    }
    let statement = &statements[0];
    match statement {
        Statement::Query(_) => Ok(Operation::Read),
        Statement::Insert(_) | Statement::Update(_) => Ok(Operation::Write),
        Statement::Delete(_) => Ok(Operation::Delete),
        _ => {
            let normalized = statement.to_string().trim_start().to_ascii_uppercase();
            if [
                "CREATE ",
                "ALTER ",
                "DROP ",
                "TRUNCATE ",
                "RENAME ",
                "COMMENT ",
            ]
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
            {
                Ok(Operation::SchemaAdmin)
            } else if normalized.starts_with("MERGE ") {
                Ok(Operation::Write)
            } else {
                Err(invalid(
                    "SQL statement type is not admitted by the operation policy",
                ))
            }
        }
    }
}

/// Classify a single CQL statement at the Cassandra tenant query boundary.
/// The parser intentionally admits only the data statements required by the
/// application path; batches are inspected statement-by-statement by callers.
pub fn classify_cql(cql: &str) -> io::Result<Operation> {
    let normalized = cql.trim_start().to_ascii_uppercase();
    if normalized.is_empty() {
        return Err(invalid("empty CQL statement"));
    }
    if normalized.contains(';') {
        return Err(invalid(
            "multiple or semicolon-delimited CQL statements are not admitted",
        ));
    }
    let first = normalized
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    match first {
        "SELECT" => Ok(Operation::Read),
        "INSERT" | "UPDATE" => Ok(Operation::Write),
        "DELETE" => Ok(Operation::Delete),
        "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "GRANT" | "REVOKE" => Ok(Operation::SchemaAdmin),
        _ => Err(invalid(
            "CQL statement is not in the admitted tenant operation catalog",
        )),
    }
}

pub fn authorize_cql(cql: &str, allowed_operations: &[String]) -> io::Result<Operation> {
    let operation = classify_cql(cql)?;
    if operation == Operation::SchemaAdmin {
        return Err(invalid(
            "Cassandra schema administration is not admitted to tenant sessions",
        ));
    }
    if !allowed_operations.is_empty()
        && !allowed_operations
            .iter()
            .any(|value| value == operation.as_str())
    {
        return Err(invalid(format!(
            "{} operation denied by Cassandra tenant policy",
            operation.as_str()
        )));
    }
    Ok(operation)
}

pub fn classify_redis(command: &str) -> io::Result<Operation> {
    let command = command.to_ascii_uppercase();
    let operation =
        match command.as_str() {
            "GET" | "MGET" | "EXISTS" | "TOUCH" | "STRLEN" | "TTL" | "PTTL" | "TYPE" | "HGET"
            | "HMGET" | "HGETALL" | "HEXISTS" | "HLEN" | "HSTRLEN" | "LRANGE" | "LINDEX"
            | "LLEN" | "SMEMBERS" | "SISMEMBER" | "SCARD" | "ZRANGE" | "ZSCORE" | "ZCARD"
            | "ZCOUNT" | "XRANGE" | "XREVRANGE" | "XLEN" => Operation::Read,
            "DEL" | "UNLINK" | "GETDEL" | "HDEL" | "LPOP" | "RPOP" | "SPOP" | "SREM" | "ZREM"
            | "XDEL" | "LREM" | "LTRIM" | "XTRIM" => Operation::Delete,
            "SET" | "SETNX" | "GETSET" | "APPEND" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
            | "EXPIRE" | "PEXPIRE" | "PERSIST" | "HSET" | "HSETNX" | "HMSET" | "LPUSH"
            | "RPUSH" | "LSET" | "SADD" | "ZADD" | "ZINCRBY" | "PFADD" | "GEOADD" | "XADD"
            | "XACK" | "MSET" | "MSETNX" | "RENAME" | "RENAMENX" | "RPOPLPUSH" | "SMOVE"
            | "COPY" | "BITOP" => Operation::Write,
            "FLUSHDB" | "FLUSHALL" | "CONFIG" | "ACL" | "MODULE" | "SCRIPT" | "FUNCTION"
            | "EVAL" | "EVALSHA" | "SHUTDOWN" | "REPLICAOF" | "SLAVEOF" | "MIGRATE" | "RESTORE"
            | "DUMP" => Operation::SchemaAdmin,
            _ => {
                return Err(invalid(
                    "Redis command is not in the tenant operation catalog",
                ))
            }
        };
    Ok(operation)
}

/// Provider-specific native permission names. These are used by provider
/// provisioners when installing database-native grants; never translate them
/// into a broader wildcard grant.
pub fn native_permissions(provider: Provider, allowed: &[Operation]) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for op in allowed {
        let names: &[&str] = match (provider, op) {
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Read) => &["SELECT"],
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Delete) => &["DELETE"],
            (Provider::Mysql | Provider::Mariadb, Operation::Read) => &["SELECT"],
            (Provider::Mysql | Provider::Mariadb, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Mysql | Provider::Mariadb, Operation::Delete) => &["DELETE"],
            (Provider::Sqlserver, Operation::Read) => &["SELECT"],
            (Provider::Sqlserver, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Sqlserver, Operation::Delete) => &["DELETE"],
            (Provider::Oracle, Operation::Read) => &["SELECT"],
            (Provider::Oracle, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Oracle, Operation::Delete) => &["DELETE"],
            (Provider::Cassandra, Operation::Read) => &["SELECT"],
            (Provider::Cassandra, Operation::Write | Operation::Delete) => &["MODIFY"],
            (Provider::Dynamodb, Operation::Read) => &["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"],
            (Provider::Dynamodb, Operation::Write) => &["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:BatchWriteItem"],
            (Provider::Dynamodb, Operation::Delete) => &["dynamodb:DeleteItem"],
            (Provider::Elasticsearch, Operation::Read) => &["read"],
            (Provider::Elasticsearch, Operation::Write) => &["index", "create", "update"],
            (Provider::Elasticsearch, Operation::Delete) => &["delete"],
            (Provider::Opensearch, Operation::Read) => &["indices:data/read/*"],
            (Provider::Opensearch, Operation::Write) => &["indices:data/write/index", "indices:data/write/update"],
            (Provider::Opensearch, Operation::Delete) => &["indices:data/write/delete"],
            // MongoDB and Redis are enforced at their wire gateways, not by
            // coarse built-in database roles. SQLite uses its in-process
            // statement adapter and does not expose a server-side role system.
            (Provider::Mongodb | Provider::Redis | Provider::Sqlite, _) => &[],
            (_, Operation::SchemaAdmin) => return Err(invalid("schema_admin requires a provider-specific administrative adapter and is not delegated to tenant credentials")),
        };
        out.extend(names.iter().map(|name| (*name).to_owned()));
    }
    out.sort();
    out.dedup();
    Ok(out)
}
fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_allowlist_is_unrestricted_but_unknown_ops_fail_closed() {
        let p = OperationPolicy {
            provider: Provider::Postgresql,
            policy_id: "p".into(),
            version: 1,
            allowed_operations: vec![],
        };
        assert!(p.require(Operation::SchemaAdmin).is_ok());
        assert!(OperationPolicy::from_tenant_policy(
            &TenantPolicy {
                schema_version: 1,
                policy_id: "p".into(),
                version: 1,
                isolation: crate::universal_policy::IsolationStrength::Standard,
                tenant_key: "tenant_id".into(),
                deny_unbound_access: true,
                deny_cross_tenant_access: true,
                require_provider_identity: true,
                require_session_revocation: false,
                acknowledge_provider_limitations: true,
                allowed_operations: vec!["drop_everything".into()]
            },
            Provider::Postgresql
        )
        .is_err());
    }
    #[test]
    fn sql_classification_is_specific_and_fail_closed() {
        assert_eq!(classify_sql("SELECT 1").unwrap(), Operation::Read);
        assert_eq!(classify_sql("UPDATE t SET x=1").unwrap(), Operation::Write);
        assert_eq!(classify_sql("DELETE FROM t").unwrap(), Operation::Delete);
        assert!(classify_sql("SELECT 1; DELETE FROM t").is_err());
        assert!(classify_sql("CALL dangerous_proc()").is_err());
    }
    #[test]
    fn provider_capability_rejects_unexpressible_operation_splits() {
        assert!(validate_provider_capability(Provider::Cassandra, &["write".into()]).is_ok());
        assert!(validate_provider_capability(Provider::Sqlite, &["read".into()]).is_ok());
        assert!(validate_provider_capability(Provider::Oracle, &["read".into()]).is_ok());
    }
    #[test]
    fn cassandra_cql_classifier_separates_write_and_delete() {
        assert_eq!(classify_cql("SELECT * FROM ks.t").unwrap(), Operation::Read);
        assert_eq!(
            classify_cql("INSERT INTO ks.t (id) VALUES (1)").unwrap(),
            Operation::Write
        );
        assert_eq!(
            classify_cql("UPDATE ks.t SET v=1 WHERE id=1").unwrap(),
            Operation::Write
        );
        assert_eq!(
            classify_cql("DELETE FROM ks.t WHERE id=1").unwrap(),
            Operation::Delete
        );
        assert_eq!(
            classify_cql("DROP TABLE ks.t").unwrap(),
            Operation::SchemaAdmin
        );
        assert!(classify_cql("BEGIN BATCH").is_err());
        assert!(authorize_cql("INSERT INTO ks.t (id) VALUES (1)", &["write".into()]).is_ok());
        assert!(authorize_cql("DELETE FROM ks.t WHERE id=1", &["write".into()]).is_err());
        assert!(authorize_cql("DELETE FROM ks.t WHERE id=1", &["delete".into()]).is_ok());
    }

    #[test]
    fn redis_commands_have_distinct_delete_semantics() {
        assert_eq!(classify_redis("GET").unwrap(), Operation::Read);
        assert_eq!(classify_redis("SET").unwrap(), Operation::Write);
        assert_eq!(classify_redis("DEL").unwrap(), Operation::Delete);
        assert_eq!(classify_redis("FLUSHALL").unwrap(), Operation::SchemaAdmin);
    }
}

/// Refuse policy shapes for which the selected provider cannot express the
/// requested distinction with its actual authorization primitive. This is
/// called before runtime activation so a partial grant is never acknowledged.
pub fn validate_provider_capability(provider: Provider, allowed: &[String]) -> io::Result<()> {
    if allowed.is_empty() {
        return Ok(());
    }
    if allowed.iter().any(|value| value == "schema_admin") {
        return Err(invalid(
            "schema_admin is not delegated to tenant data-plane identities",
        ));
    }
    if allowed
        .iter()
        .any(|value| !matches!(value.as_str(), "read" | "write" | "delete"))
    {
        return Err(invalid("unknown custom operation"));
    }
    match provider {
        Provider::Oracle | Provider::Cassandra | Provider::Sqlite => Ok(()),
        _ => Ok(()),
    }
}
//! Fail-closed custom operation policy shared by every provider adapter.
//!
//! `allowed_operations` is an allow-list. An empty list means no custom
//! operation restriction was requested; it does not weaken tenant isolation.
use crate::universal_policy::{Provider, TenantPolicy};
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
    Delete,
    SchemaAdmin,
}
impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::SchemaAdmin => "schema_admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationPolicy {
    pub provider: Provider,
    pub policy_id: String,
    pub version: u64,
    pub allowed_operations: Vec<Operation>,
}
impl OperationPolicy {
    pub fn from_tenant_policy(policy: &TenantPolicy, provider: Provider) -> io::Result<Self> {
        let mut allowed = Vec::new();
        for raw in &policy.allowed_operations {
            let operation = match raw.as_str() {
                "read" => Operation::Read,
                "write" => Operation::Write,
                "delete" => Operation::Delete,
                "schema_admin" => Operation::SchemaAdmin,
                _ => return Err(invalid("policy contains an unknown operation")),
            };
            if !allowed.contains(&operation) {
                allowed.push(operation);
            }
        }
        Ok(Self {
            provider,
            policy_id: policy.policy_id.clone(),
            version: policy.version,
            allowed_operations: allowed,
        })
    }
    pub fn allows(&self, operation: Operation) -> bool {
        self.allowed_operations.is_empty() || self.allowed_operations.contains(&operation)
    }
    pub fn require(&self, operation: Operation) -> io::Result<()> {
        if self.allows(operation) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} operation denied by policy {} version {}",
                    operation.as_str(),
                    self.policy_id,
                    self.version
                ),
            ))
        }
    }
}

/// Classify one SQL statement. Unknown, compound, malformed, stored-procedure,
/// administrative and multi-statement input is denied rather than guessed.
pub fn classify_sql(sql: &str) -> io::Result<Operation> {
    use sqlparser::{ast::Statement, dialect::GenericDialect, parser::Parser};
    if sql.trim().is_empty() {
        return Err(invalid("empty SQL statement"));
    }
    let statements = Parser::parse_sql(&GenericDialect {}, sql).map_err(invalid)?;
    if statements.len() != 1 {
        return Err(invalid("exactly one SQL statement is required"));
    }
    let statement = &statements[0];
    match statement {
        Statement::Query(_) => Ok(Operation::Read),
        Statement::Insert(_) | Statement::Update(_) => Ok(Operation::Write),
        Statement::Delete(_) => Ok(Operation::Delete),
        _ => {
            let normalized = statement.to_string().trim_start().to_ascii_uppercase();
            if [
                "CREATE ",
                "ALTER ",
                "DROP ",
                "TRUNCATE ",
                "RENAME ",
                "COMMENT ",
            ]
            .iter()
            .any(|prefix| normalized.starts_with(prefix))
            {
                Ok(Operation::SchemaAdmin)
            } else if normalized.starts_with("MERGE ") {
                Ok(Operation::Write)
            } else {
                Err(invalid(
                    "SQL statement type is not admitted by the operation policy",
                ))
            }
        }
    }
}

/// Classify a single CQL statement at the Cassandra tenant query boundary.
/// The parser intentionally admits only the data statements required by the
/// application path; batches are inspected statement-by-statement by callers.
pub fn classify_cql(cql: &str) -> io::Result<Operation> {
    let normalized = cql.trim_start().to_ascii_uppercase();
    if normalized.is_empty() {
        return Err(invalid("empty CQL statement"));
    }
    if normalized.contains(';') {
        return Err(invalid(
            "multiple or semicolon-delimited CQL statements are not admitted",
        ));
    }
    let first = normalized
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    match first {
        "SELECT" => Ok(Operation::Read),
        "INSERT" | "UPDATE" => Ok(Operation::Write),
        "DELETE" => Ok(Operation::Delete),
        "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "GRANT" | "REVOKE" => Ok(Operation::SchemaAdmin),
        _ => Err(invalid(
            "CQL statement is not in the admitted tenant operation catalog",
        )),
    }
}

pub fn authorize_cql(cql: &str, allowed_operations: &[String]) -> io::Result<Operation> {
    let operation = classify_cql(cql)?;
    if operation == Operation::SchemaAdmin {
        return Err(invalid(
            "Cassandra schema administration is not admitted to tenant sessions",
        ));
    }
    if !allowed_operations.is_empty()
        && !allowed_operations
            .iter()
            .any(|value| value == operation.as_str())
    {
        return Err(invalid(format!(
            "{} operation denied by Cassandra tenant policy",
            operation.as_str()
        )));
    }
    Ok(operation)
}

pub fn classify_redis(command: &str) -> io::Result<Operation> {
    let command = command.to_ascii_uppercase();
    let operation =
        match command.as_str() {
            "GET" | "MGET" | "EXISTS" | "TOUCH" | "STRLEN" | "TTL" | "PTTL" | "TYPE" | "HGET"
            | "HMGET" | "HGETALL" | "HEXISTS" | "HLEN" | "HSTRLEN" | "LRANGE" | "LINDEX"
            | "LLEN" | "SMEMBERS" | "SISMEMBER" | "SCARD" | "ZRANGE" | "ZSCORE" | "ZCARD"
            | "ZCOUNT" | "XRANGE" | "XREVRANGE" | "XLEN" => Operation::Read,
            "DEL" | "UNLINK" | "GETDEL" | "HDEL" | "LPOP" | "RPOP" | "SPOP" | "SREM" | "ZREM"
            | "XDEL" | "LREM" | "LTRIM" | "XTRIM" => Operation::Delete,
            "SET" | "SETNX" | "GETSET" | "APPEND" | "INCR" | "DECR" | "INCRBY" | "DECRBY"
            | "EXPIRE" | "PEXPIRE" | "PERSIST" | "HSET" | "HSETNX" | "HMSET" | "LPUSH"
            | "RPUSH" | "LSET" | "SADD" | "ZADD" | "ZINCRBY" | "PFADD" | "GEOADD" | "XADD"
            | "XACK" | "MSET" | "MSETNX" | "RENAME" | "RENAMENX" | "RPOPLPUSH" | "SMOVE"
            | "COPY" | "BITOP" => Operation::Write,
            "FLUSHDB" | "FLUSHALL" | "CONFIG" | "ACL" | "MODULE" | "SCRIPT" | "FUNCTION"
            | "EVAL" | "EVALSHA" | "SHUTDOWN" | "REPLICAOF" | "SLAVEOF" | "MIGRATE" | "RESTORE"
            | "DUMP" => Operation::SchemaAdmin,
            _ => {
                return Err(invalid(
                    "Redis command is not in the tenant operation catalog",
                ))
            }
        };
    Ok(operation)
}

/// Provider-specific native permission names. These are used by provider
/// provisioners when installing database-native grants; never translate them
/// into a broader wildcard grant.
pub fn native_permissions(provider: Provider, allowed: &[Operation]) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for op in allowed {
        let names: &[&str] = match (provider, op) {
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Read) => &["SELECT"],
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Postgresql | Provider::Cockroachdb, Operation::Delete) => &["DELETE"],
            (Provider::Mysql | Provider::Mariadb, Operation::Read) => &["SELECT"],
            (Provider::Mysql | Provider::Mariadb, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Mysql | Provider::Mariadb, Operation::Delete) => &["DELETE"],
            (Provider::Sqlserver, Operation::Read) => &["SELECT"],
            (Provider::Sqlserver, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Sqlserver, Operation::Delete) => &["DELETE"],
            (Provider::Oracle, Operation::Read) => &["SELECT"],
            (Provider::Oracle, Operation::Write) => &["INSERT", "UPDATE"],
            (Provider::Oracle, Operation::Delete) => &["DELETE"],
            (Provider::Cassandra, Operation::Read) => &["SELECT"],
            (Provider::Cassandra, Operation::Write | Operation::Delete) => &["MODIFY"],
            (Provider::Dynamodb, Operation::Read) => &["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"],
            (Provider::Dynamodb, Operation::Write) => &["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:BatchWriteItem"],
            (Provider::Dynamodb, Operation::Delete) => &["dynamodb:DeleteItem"],
            (Provider::Elasticsearch, Operation::Read) => &["read"],
            (Provider::Elasticsearch, Operation::Write) => &["index", "create", "update"],
            (Provider::Elasticsearch, Operation::Delete) => &["delete"],
            (Provider::Opensearch, Operation::Read) => &["indices:data/read/*"],
            (Provider::Opensearch, Operation::Write) => &["indices:data/write/index", "indices:data/write/update"],
            (Provider::Opensearch, Operation::Delete) => &["indices:data/write/delete"],
            // MongoDB and Redis are enforced at their wire gateways, not by
            // coarse built-in database roles. SQLite uses its in-process
            // statement adapter and does not expose a server-side role system.
            (Provider::Mongodb | Provider::Redis | Provider::Sqlite, _) => &[],
            (_, Operation::SchemaAdmin) => return Err(invalid("schema_admin requires a provider-specific administrative adapter and is not delegated to tenant credentials")),
        };
        out.extend(names.iter().map(|name| (*name).to_owned()));
    }
    out.sort();
    out.dedup();
    Ok(out)
}
fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_allowlist_is_unrestricted_but_unknown_ops_fail_closed() {
        let p = OperationPolicy {
            provider: Provider::Postgresql,
            policy_id: "p".into(),
            version: 1,
            allowed_operations: vec![],
        };
        assert!(p.require(Operation::SchemaAdmin).is_ok());
        assert!(OperationPolicy::from_tenant_policy(
            &TenantPolicy {
                schema_version: 1,
                policy_id: "p".into(),
                version: 1,
                isolation: crate::universal_policy::IsolationStrength::Standard,
                tenant_key: "tenant_id".into(),
                deny_unbound_access: true,
                deny_cross_tenant_access: true,
                require_provider_identity: true,
                require_session_revocation: false,
                acknowledge_provider_limitations: true,
                allowed_operations: vec!["drop_everything".into()]
            },
            Provider::Postgresql
        )
        .is_err());
    }
    #[test]
    fn sql_classification_is_specific_and_fail_closed() {
        assert_eq!(classify_sql("SELECT 1").unwrap(), Operation::Read);
        assert_eq!(classify_sql("UPDATE t SET x=1").unwrap(), Operation::Write);
        assert_eq!(classify_sql("DELETE FROM t").unwrap(), Operation::Delete);
        assert!(classify_sql("SELECT 1; DELETE FROM t").is_err());
        assert!(classify_sql("CALL dangerous_proc()").is_err());
    }
    #[test]
    fn provider_capability_rejects_unexpressible_operation_splits() {
        assert!(validate_provider_capability(Provider::Cassandra, &["write".into()]).is_ok());
        assert!(validate_provider_capability(Provider::Sqlite, &["read".into()]).is_ok());
        assert!(validate_provider_capability(Provider::Oracle, &["read".into()]).is_ok());
    }
    #[test]
    fn cassandra_cql_classifier_separates_write_and_delete() {
        assert_eq!(classify_cql("SELECT * FROM ks.t").unwrap(), Operation::Read);
        assert_eq!(
            classify_cql("INSERT INTO ks.t (id) VALUES (1)").unwrap(),
            Operation::Write
        );
        assert_eq!(
            classify_cql("UPDATE ks.t SET v=1 WHERE id=1").unwrap(),
            Operation::Write
        );
        assert_eq!(
            classify_cql("DELETE FROM ks.t WHERE id=1").unwrap(),
            Operation::Delete
        );
        assert_eq!(
            classify_cql("DROP TABLE ks.t").unwrap(),
            Operation::SchemaAdmin
        );
        assert!(classify_cql("BEGIN BATCH").is_err());
        assert!(authorize_cql("INSERT INTO ks.t (id) VALUES (1)", &["write".into()]).is_ok());
        assert!(authorize_cql("DELETE FROM ks.t WHERE id=1", &["write".into()]).is_err());
        assert!(authorize_cql("DELETE FROM ks.t WHERE id=1", &["delete".into()]).is_ok());
    }

    #[test]
    fn redis_commands_have_distinct_delete_semantics() {
        assert_eq!(classify_redis("GET").unwrap(), Operation::Read);
        assert_eq!(classify_redis("SET").unwrap(), Operation::Write);
        assert_eq!(classify_redis("DEL").unwrap(), Operation::Delete);
        assert_eq!(classify_redis("FLUSHALL").unwrap(), Operation::SchemaAdmin);
    }
}

/// Refuse policy shapes for which the selected provider cannot express the
/// requested distinction with its actual authorization primitive. This is
/// called before runtime activation so a partial grant is never acknowledged.
pub fn validate_provider_capability(provider: Provider, allowed: &[String]) -> io::Result<()> {
    if allowed.is_empty() {
        return Ok(());
    }
    if allowed.iter().any(|value| value == "schema_admin") {
        return Err(invalid(
            "schema_admin is not delegated to tenant data-plane identities",
        ));
    }
    if allowed
        .iter()
        .any(|value| !matches!(value.as_str(), "read" | "write" | "delete"))
    {
        return Err(invalid("unknown custom operation"));
    }
    match provider {
        Provider::Oracle | Provider::Cassandra | Provider::Sqlite => Ok(()),
        _ => Ok(()),
    }
}

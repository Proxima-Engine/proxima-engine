use async_trait::async_trait;

pub struct OracleTenant {
    tenant_id: String,
    username: String,
    application_username: String,
    password: String,
    application_password: String,
    owner_password: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleTenantError {
    InvalidTenantId,
    WeakPassword,
    Provider(String),
}
impl std::fmt::Display for OracleTenantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTenantId => write!(f, "invalid Oracle tenant identifier"),
            Self::WeakPassword => write!(
                f,
                "Oracle tenant password must contain at least 24 printable ASCII characters"
            ),
            Self::Provider(e) => write!(f, "Oracle operation failed: {e}"),
        }
    }
}
impl std::error::Error for OracleTenantError {}
/// Oracle schema-per-tenant lifecycle. Run only through a separately
/// authenticated administrative connection with narrowly scoped privileges.
impl OracleTenant {
    pub fn new(id: &str, password: &str) -> Result<Self, OracleTenantError> {
        if id.is_empty()
            || id.len() > 24
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(OracleTenantError::InvalidTenantId);
        }
        validate_password(password)?;
        let id = id.to_ascii_uppercase();
        let owner_password = derive_owner_password(&id, password);
        let application_password = derive_application_password(&id, password);
        Ok(Self {
            username: format!("PROXIMA_{}_OWNER", id),
            application_username: format!("PROXIMA_{}_APP", id),
            tenant_id: id,
            password: password.to_owned(),
            application_password,
            owner_password,
        })
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    /// Application connections must use this identity, never the schema owner.
    pub fn connect_user(&self) -> &str {
        &self.application_username
    }
    pub fn application_username(&self) -> &str {
        &self.application_username
    }
    /// Derived tenant application password; never use the schema-owner secret.
    pub fn application_password(&self) -> &str {
        &self.application_password
    }
    pub fn provisioning_sql(&self) -> Vec<String> {
        vec![
            format!("CREATE USER {} IDENTIFIED BY \"{}\" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP QUOTA 100M ON USERS", self.username, esc_oracle(&self.owner_password)),
            format!("GRANT CREATE SESSION, CREATE TABLE, CREATE SEQUENCE, CREATE VIEW, CREATE PROCEDURE, CREATE TRIGGER TO {}", self.username),
            format!("ALTER USER {} DEFAULT ROLE NONE", self.username),
            format!("CREATE USER {} IDENTIFIED BY \"{}\" DEFAULT TABLESPACE USERS TEMPORARY TABLESPACE TEMP", self.application_username, esc_oracle(&self.application_password)),
            format!("GRANT CREATE SESSION TO {}", self.application_username),
            format!("ALTER USER {} DEFAULT ROLE NONE", self.application_username),
        ]
    }
    pub async fn provision<E: OracleExecutor>(&self, exec: &E) -> Result<(), OracleTenantError> {
        self.provision_with_operations(exec, &[]).await
    }
    pub async fn provision_with_operations<E: OracleExecutor>(
        &self,
        exec: &E,
        allowed: &[String],
    ) -> Result<(), OracleTenantError> {
        if allowed
            .iter()
            .any(|op| !matches!(op.as_str(), "read" | "write" | "delete"))
        {
            return Err(provider(
                "Oracle tenant policy contains an unsupported operation",
            ));
        }
        if !exec.user_exists(&self.username).await.map_err(provider)? {
            exec.execute(&self.provisioning_sql()[0])
                .await
                .map_err(provider)?;
        }
        for sql in self.provisioning_sql().into_iter().skip(1).take(2) {
            exec.execute(&sql).await.map_err(provider)?;
        }
        exec.execute(&format!("ALTER USER {} ACCOUNT UNLOCK", self.username))
            .await
            .map_err(provider)?;
        if !exec
            .user_exists(&self.application_username)
            .await
            .map_err(provider)?
        {
            exec.execute(&self.provisioning_sql()[3])
                .await
                .map_err(provider)?;
        }
        exec.execute(&self.provisioning_sql()[4])
            .await
            .map_err(provider)?;
        exec.execute(&self.provisioning_sql()[5])
            .await
            .map_err(provider)?;
        exec.execute(&format!(
            "ALTER USER {} ACCOUNT UNLOCK",
            self.application_username
        ))
        .await
        .map_err(provider)?;
        self.apply_object_grants(exec, allowed).await?;
        self.verify_with_operations(exec, allowed).await
    }
    async fn apply_object_grants<E: OracleExecutor>(
        &self,
        exec: &E,
        allowed: &[String],
    ) -> Result<(), OracleTenantError> {
        if allowed
            .iter()
            .any(|op| !matches!(op.as_str(), "read" | "write" | "delete"))
        {
            return Err(provider(
                "Oracle tenant policy contains an unsupported operation",
            ));
        }
        let mut expected = std::collections::HashSet::new();
        for (object, object_type) in exec
            .tenant_objects(&self.username)
            .await
            .map_err(provider)?
        {
            let object_sql = format!(
                "\"{}\".\"{}\"",
                esc_ident(&self.username),
                esc_ident(&object)
            );
            let privileges = oracle_object_privileges(&object_type, allowed);
            for privilege in privileges {
                expected.insert((object.clone(), privilege.to_owned()));
                exec.execute(&format!(
                    "GRANT {privilege} ON {object_sql} TO {}",
                    self.application_username
                ))
                .await
                .map_err(provider)?;
            }
        }
        let current = exec
            .tenant_object_privileges(&self.application_username, &self.username)
            .await
            .map_err(provider)?;
        for (object, privilege) in current {
            if !expected.contains(&(object.clone(), privilege.clone())) {
                exec.execute(&format!(
                    "REVOKE {privilege} ON \"{}\".\"{}\" FROM {}",
                    esc_ident(&self.username),
                    esc_ident(&object),
                    self.application_username
                ))
                .await
                .map_err(provider)?;
            }
        }
        Ok(())
    }
    pub async fn verify_with_operations<E: OracleExecutor>(
        &self,
        exec: &E,
        allowed: &[String],
    ) -> Result<(), OracleTenantError> {
        if allowed
            .iter()
            .any(|op| !matches!(op.as_str(), "read" | "write" | "delete"))
        {
            return Err(provider(
                "Oracle tenant policy contains an unsupported operation",
            ));
        }
        self.verify_owner(exec).await?;
        if !exec
            .user_exists(&self.application_username)
            .await
            .map_err(provider)?
            || exec
                .account_locked(&self.application_username)
                .await
                .map_err(provider)?
        {
            return Err(provider(
                "Oracle tenant application identity is missing or locked",
            ));
        }
        let app_system = exec
            .system_privileges(&self.application_username)
            .await
            .map_err(provider)?;
        let expected_app_system = ["CREATE SESSION".to_owned()]
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        if app_system != expected_app_system {
            return Err(provider(
                "Oracle application identity must have CREATE SESSION only",
            ));
        }
        if exec
            .has_dangerous_role(&self.application_username)
            .await
            .map_err(provider)?
        {
            return Err(provider("Oracle application identity has an elevated role"));
        }
        let mut expected = std::collections::HashSet::new();
        for (object, object_type) in exec
            .tenant_objects(&self.username)
            .await
            .map_err(provider)?
        {
            for privilege in oracle_object_privileges(&object_type, allowed) {
                expected.insert((object.clone(), privilege.to_owned()));
            }
        }
        if exec
            .has_external_object_privileges(&self.application_username, &self.username)
            .await
            .map_err(provider)?
        {
            return Err(provider(
                "Oracle application identity has object grants outside its tenant schema",
            ));
        }
        if exec
            .has_grantable_object_privileges(&self.application_username)
            .await
            .map_err(provider)?
        {
            return Err(provider(
                "Oracle application identity has grantable object privileges",
            ));
        }
        let actual = exec
            .tenant_object_privileges(&self.application_username, &self.username)
            .await
            .map_err(provider)?
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        if actual != expected {
            return Err(provider(
                "Oracle application object grants do not match the custom operation allow-list",
            ));
        }
        Ok(())
    }
    async fn verify_owner<E: OracleExecutor>(&self, exec: &E) -> Result<(), OracleTenantError> {
        if !exec.user_exists(&self.username).await.map_err(provider)?
            || exec
                .account_locked(&self.username)
                .await
                .map_err(provider)?
        {
            return Err(provider("Oracle tenant schema owner is missing or locked"));
        }
        let expected = [
            "CREATE SESSION",
            "CREATE TABLE",
            "CREATE SEQUENCE",
            "CREATE VIEW",
            "CREATE PROCEDURE",
            "CREATE TRIGGER",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<std::collections::HashSet<_>>();
        if exec
            .system_privileges(&self.username)
            .await
            .map_err(provider)?
            != expected
        {
            return Err(provider(
                "Oracle schema owner system privileges do not match the required DDL-only set",
            ));
        }
        if exec
            .has_dangerous_role(&self.username)
            .await
            .map_err(provider)?
        {
            return Err(provider("Oracle schema owner has an elevated role"));
        }
        Ok(())
    }
    pub async fn verify<E: OracleExecutor>(&self, exec: &E) -> Result<(), OracleTenantError> {
        self.verify_with_operations(exec, &[]).await
    }
    pub async fn rotate<E: OracleExecutor>(
        &mut self,
        exec: &E,
        new_password: &str,
    ) -> Result<(), OracleTenantError> {
        validate_password(new_password)?;
        exec.execute(&format!(
            "ALTER USER {} IDENTIFIED BY \"{}\"",
            self.username,
            esc_oracle(&derive_owner_password(&self.tenant_id, new_password))
        ))
        .await
        .map_err(provider)?;
        let new_application_password = derive_application_password(&self.tenant_id, new_password);
        exec.execute(&format!(
            "ALTER USER {} IDENTIFIED BY \"{}\"",
            self.application_username,
            esc_oracle(&new_application_password)
        ))
        .await
        .map_err(provider)?;
        self.password = new_password.to_owned();
        self.application_password = new_application_password;
        self.owner_password = derive_owner_password(&self.tenant_id, new_password);
        Ok(())
    }
    /// Non-destructive revocation: lock account and revoke its application privileges.
    pub async fn revoke<E: OracleExecutor>(&self, exec: &E) -> Result<(), OracleTenantError> {
        for (object, privilege) in exec
            .tenant_object_privileges(&self.application_username, &self.username)
            .await
            .map_err(provider)?
        {
            exec.execute(&format!(
                "REVOKE {privilege} ON \"{}\".\"{}\" FROM {}",
                esc_ident(&self.username),
                esc_ident(&object),
                self.application_username
            ))
            .await
            .map_err(provider)?;
        }
        exec.execute(&format!(
            "ALTER USER {} ACCOUNT LOCK",
            self.application_username
        ))
        .await
        .map_err(provider)?;
        exec.execute(&format!("ALTER USER {} ACCOUNT LOCK", self.username))
            .await
            .map_err(provider)?;
        for p in [
            "CREATE SESSION",
            "CREATE TABLE",
            "CREATE SEQUENCE",
            "CREATE VIEW",
            "CREATE PROCEDURE",
            "CREATE TRIGGER",
        ] {
            exec.execute(&format!("REVOKE {} FROM {}", p, self.username))
                .await
                .map_err(provider)?;
        }
        // Account locking blocks new logins; disconnect existing database sessions too.
        // This requires the separately configured administrative executor to have
        // the Oracle privilege needed for ALTER SYSTEM DISCONNECT SESSION.
        exec.terminate_user_sessions(&self.application_username)
            .await
            .map_err(provider)?;
        exec.terminate_user_sessions(&self.username)
            .await
            .map_err(provider)?;
        Ok(())
    }
    /// Destructive offboarding. Removes the schema and all tenant-owned objects.
    pub async fn destroy<E: OracleExecutor>(&self, exec: &E) -> Result<(), OracleTenantError> {
        exec.execute(&format!("DROP USER {} CASCADE", self.application_username))
            .await
            .map_err(provider)?;
        exec.execute(&format!("DROP USER {} CASCADE", self.username))
            .await
            .map_err(provider)
    }
}
#[async_trait]
pub trait OracleExecutor: Send + Sync {
    async fn execute(&self, sql: &str) -> Result<(), String>;
    async fn terminate_user_sessions(&self, user: &str) -> Result<(), String>;
    async fn user_exists(&self, user: &str) -> Result<bool, String>;
    async fn account_locked(&self, user: &str) -> Result<bool, String>;
    async fn has_system_privilege(&self, user: &str, privilege: &str) -> Result<bool, String>;
    async fn has_dangerous_role(&self, user: &str) -> Result<bool, String>;
    async fn system_privileges(
        &self,
        user: &str,
    ) -> Result<std::collections::HashSet<String>, String>;
    async fn has_external_object_privileges(
        &self,
        grantee: &str,
        owner: &str,
    ) -> Result<bool, String>;
    async fn has_grantable_object_privileges(&self, grantee: &str) -> Result<bool, String>;
    async fn tenant_objects(&self, owner: &str) -> Result<Vec<(String, String)>, String>;
    async fn tenant_object_privileges(
        &self,
        grantee: &str,
        owner: &str,
    ) -> Result<Vec<(String, String)>, String>;
}
fn oracle_object_privileges(object_type: &str, allowed: &[String]) -> Vec<&'static str> {
    let all = allowed.is_empty();
    let read = all || allowed.iter().any(|op| op == "read");
    let write = all || allowed.iter().any(|op| op == "write");
    let delete = all || allowed.iter().any(|op| op == "delete");
    if object_type == "SEQUENCE" {
        if read || write {
            vec!["SELECT"]
        } else {
            Vec::new()
        }
    } else {
        let mut privileges = Vec::new();
        if read {
            privileges.push("SELECT");
        }
        if write {
            privileges.extend(["INSERT", "UPDATE"]);
        }
        if delete {
            privileges.push("DELETE");
        }
        privileges
    }
}

fn provider(e: impl ToString) -> OracleTenantError {
    OracleTenantError::Provider(e.to_string())
}
fn validate_password(p: &str) -> Result<(), OracleTenantError> {
    if p.len() < 24 || !p.bytes().all(|b| (33..=126).contains(&b)) {
        Err(OracleTenantError::WeakPassword)
    } else {
        Ok(())
    }
}

fn esc_ident(value: &str) -> String {
    value.replace('"', "\"\"")
}
fn derive_owner_password(tenant_id: &str, password: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest =
        Sha256::digest(format!("agata-proxima-oracle-owner-v1:{tenant_id}:{password}").as_bytes());
    format!("O{}!z", hex::encode(digest))
}
fn derive_application_password(tenant_id: &str, password: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest =
        Sha256::digest(format!("agata-proxima-oracle-app-v1:{tenant_id}:{password}").as_bytes());
    format!("A{}!z", hex::encode(digest))
}
fn esc_oracle(p: &str) -> String {
    p.replace('"', "\"\"")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generates_limited_schema_owner() {
        let t = OracleTenant::new("customer_01", "a-long-random-test-password").unwrap();
        let s = t.provisioning_sql().join("\n");
        assert!(s.contains("GRANT CREATE SESSION, CREATE TABLE"));
        assert!(s.contains("PROXIMA_CUSTOMER_01_APP"));
        assert!(s.contains("GRANT CREATE SESSION TO PROXIMA_CUSTOMER_01_APP"));
        assert!(!s.contains("CREATE TABLE TO PROXIMA_CUSTOMER_01_APP"));
        assert!(t.connect_user().ends_with("_APP"));
        assert_ne!(t.owner_password, t.password);
        assert_ne!(t.application_password, t.password);
        assert_ne!(t.owner_password, t.application_password);
        assert!(s.contains("DEFAULT ROLE NONE"));
        assert!(!s.contains("DBA"));
        assert!(!s.contains("ANY TABLE"));
    }
    #[test]
    fn oracle_application_grants_separate_write_and_delete() {
        assert_eq!(
            oracle_object_privileges("TABLE", &["write".into()]),
            vec!["INSERT", "UPDATE"]
        );
        assert_eq!(
            oracle_object_privileges("TABLE", &["delete".into()]),
            vec!["DELETE"]
        );
        assert_eq!(
            oracle_object_privileges("TABLE", &["read".into()]),
            vec!["SELECT"]
        );
        assert_eq!(
            oracle_object_privileges("SEQUENCE", &["delete".into()]),
            Vec::<&str>::new()
        );
        assert_eq!(
            oracle_object_privileges("SEQUENCE", &["write".into()]),
            vec!["SELECT"]
        );
    }

    #[test]
    fn rejects_bad_identifiers_and_passwords() {
        assert!(OracleTenant::new("A; DROP USER X", "a-long-random-test-password").is_err());
        assert!(OracleTenant::new("tenant", "short").is_err());
    }
}

/// Concrete Oracle administrative executor backed by the pure-Rust TNS driver.
/// TLS is enabled for every connection; no plaintext Oracle administration path
/// is exposed by this adapter.
#[derive(Clone)]
pub struct OracleRsExecutor {
    host: String,
    port: u16,
    service: String,
    username: String,
    password: String,
    wallet: Option<(String, Option<String>)>,
}

impl OracleRsExecutor {
    pub fn new(
        host: &str,
        port: u16,
        service: &str,
        username: &str,
        password: &str,
    ) -> Result<Self, OracleTenantError> {
        if host.trim().is_empty()
            || host.len() > 255
            || port == 0
            || service.trim().is_empty()
            || service.len() > 128
            || username.trim().is_empty()
            || username.len() > 128
            || password.is_empty()
            || password.len() > 4096
        {
            return Err(OracleTenantError::Provider(
                "invalid Oracle TLS connection configuration".into(),
            ));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            service: service.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            wallet: None,
        })
    }

    pub fn with_wallet(
        mut self,
        wallet_path: &str,
        wallet_password: Option<&str>,
    ) -> Result<Self, OracleTenantError> {
        if wallet_path.trim().is_empty() || wallet_path.len() > 1024 {
            return Err(OracleTenantError::Provider(
                "invalid Oracle wallet path".into(),
            ));
        }
        self.wallet = Some((wallet_path.to_owned(), wallet_password.map(str::to_owned)));
        Ok(self)
    }

    async fn connect(&self) -> Result<oracle_rs::Connection, String> {
        let config = oracle_rs::Config::new(
            &self.host,
            self.port,
            &self.service,
            &self.username,
            &self.password,
        );
        let config = if let Some((wallet, wallet_password)) = &self.wallet {
            config
                .with_wallet(wallet, wallet_password.as_deref())
                .map_err(|e| e.to_string())?
        } else {
            config.with_tls().map_err(|e| e.to_string())?
        };
        oracle_rs::Connection::connect_with_config(config)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl OracleExecutor for OracleRsExecutor {
    async fn execute(&self, sql: &str) -> Result<(), String> {
        let connection = self.connect().await?;
        connection
            .execute(sql, &[])
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn terminate_user_sessions(&self, user: &str) -> Result<(), String> {
        let connection = self.connect().await?;
        let result = connection.query(
            "SELECT TO_CHAR(sid), TO_CHAR(serial#) FROM v$session WHERE username = :1 AND type = 'USER' AND sid <> SYS_CONTEXT('USERENV','SID')",
            &[oracle_rs::Value::String(user.to_owned())],
        ).await.map_err(|e| e.to_string())?;
        for row in result.rows {
            let sid = row
                .get_string(0)
                .ok_or_else(|| "Oracle session SID is missing".to_owned())?
                .parse::<u32>()
                .map_err(|e| format!("invalid Oracle session SID: {e}"))?;
            let serial = row
                .get_string(1)
                .ok_or_else(|| "Oracle session serial is missing".to_owned())?
                .parse::<u32>()
                .map_err(|e| format!("invalid Oracle session serial: {e}"))?;
            connection
                .execute(
                    &format!("ALTER SYSTEM DISCONNECT SESSION '{sid},{serial}' IMMEDIATE"),
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    async fn user_exists(&self, user: &str) -> Result<bool, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT username FROM all_users WHERE username = :1",
                &[oracle_rs::Value::String(user.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(!result.rows.is_empty())
    }

    async fn account_locked(&self, user: &str) -> Result<bool, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT account_status FROM dba_users WHERE username = :1",
                &[oracle_rs::Value::String(user.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        let Some(row) = result.rows.first() else {
            return Ok(true);
        };
        let status = row.get_string(0).unwrap_or("");
        Ok(status != "OPEN")
    }

    async fn has_system_privilege(&self, user: &str, privilege: &str) -> Result<bool, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT privilege FROM dba_sys_privs WHERE grantee = :1 AND privilege = :2",
                &[
                    oracle_rs::Value::String(user.to_owned()),
                    oracle_rs::Value::String(privilege.to_owned()),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(!result.rows.is_empty())
    }

    async fn has_dangerous_role(&self, user: &str) -> Result<bool, String> {
        let connection = self.connect().await?;
        let role_result = connection
            .query(
                "SELECT granted_role FROM dba_role_privs WHERE grantee = :1",
                &[oracle_rs::Value::String(user.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        if !role_result.rows.is_empty() {
            return Ok(true);
        }
        let privilege_result = connection.query(
            "SELECT privilege FROM dba_sys_privs WHERE grantee = :1 AND privilege IN ('ALTER SYSTEM','CREATE USER','DROP USER','GRANT ANY PRIVILEGE','GRANT ANY ROLE','BECOME USER','EXEMPT ACCESS POLICY','UNLIMITED TABLESPACE','SELECT ANY DICTIONARY','SELECT ANY TABLE','INSERT ANY TABLE','UPDATE ANY TABLE','DELETE ANY TABLE','CREATE ANY TABLE','ALTER ANY TABLE','DROP ANY TABLE','CREATE ANY PROCEDURE','ALTER ANY PROCEDURE','DROP ANY PROCEDURE')",
            &[oracle_rs::Value::String(user.to_owned())],
        ).await.map_err(|e| e.to_string())?;
        Ok(!privilege_result.rows.is_empty())
    }

    async fn system_privileges(
        &self,
        user: &str,
    ) -> Result<std::collections::HashSet<String>, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT privilege FROM dba_sys_privs WHERE grantee = :1",
                &[oracle_rs::Value::String(user.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        result
            .rows
            .into_iter()
            .map(|row| {
                row.get_string(0)
                    .map(str::to_owned)
                    .ok_or_else(|| "Oracle system privilege is missing".to_owned())
            })
            .collect()
    }

    async fn has_external_object_privileges(
        &self,
        grantee: &str,
        owner: &str,
    ) -> Result<bool, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT table_name FROM dba_tab_privs WHERE grantee = :1 AND owner <> :2",
                &[
                    oracle_rs::Value::String(grantee.to_owned()),
                    oracle_rs::Value::String(owner.to_owned()),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(!result.rows.is_empty())
    }

    async fn has_grantable_object_privileges(&self, grantee: &str) -> Result<bool, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT table_name FROM dba_tab_privs WHERE grantee = :1 AND grantable = 'YES'",
                &[oracle_rs::Value::String(grantee.to_owned())],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(!result.rows.is_empty())
    }

    async fn tenant_objects(&self, owner: &str) -> Result<Vec<(String, String)>, String> {
        let connection = self.connect().await?;
        let result = connection.query(
            "SELECT object_name, object_type FROM all_objects WHERE owner = :1 AND object_type IN ('TABLE','VIEW','SEQUENCE') AND generated = 'N'",
            &[oracle_rs::Value::String(owner.to_owned())],
        ).await.map_err(|e| e.to_string())?;
        result
            .rows
            .into_iter()
            .map(|row| {
                let name = row
                    .get_string(0)
                    .ok_or_else(|| "Oracle object name is missing".to_owned())?
                    .to_owned();
                let kind = row
                    .get_string(1)
                    .ok_or_else(|| "Oracle object type is missing".to_owned())?
                    .to_owned();
                Ok((name, kind))
            })
            .collect()
    }

    async fn tenant_object_privileges(
        &self,
        grantee: &str,
        owner: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let connection = self.connect().await?;
        let result = connection
            .query(
                "SELECT table_name, privilege FROM dba_tab_privs WHERE grantee = :1 AND owner = :2",
                &[
                    oracle_rs::Value::String(grantee.to_owned()),
                    oracle_rs::Value::String(owner.to_owned()),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        result
            .rows
            .into_iter()
            .map(|row| {
                let object = row
                    .get_string(0)
                    .ok_or_else(|| "Oracle grant object is missing".to_owned())?
                    .to_owned();
                let privilege = row
                    .get_string(1)
                    .ok_or_else(|| "Oracle grant privilege is missing".to_owned())?
                    .to_owned();
                Ok((object, privilege))
            })
            .collect()
    }
}

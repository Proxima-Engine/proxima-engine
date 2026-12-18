use rusqlite::Params;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DATABASE_FILE: &str = "tenant.sqlite";

#[derive(Debug)]
pub enum SqliteTenantError {
    InvalidTenantId,
    Io(io::Error),
    Sqlite(rusqlite::Error),
    UnsafePath,
    Revoked,
}
impl std::fmt::Display for SqliteTenantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTenantId => write!(f, "invalid SQLite tenant identifier"),
            Self::Io(e) => write!(f, "SQLite tenant storage I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::UnsafePath => write!(
                f,
                "SQLite tenant storage path is not a safe regular directory or file"
            ),
            Self::Revoked => write!(f, "SQLite tenant identity has been revoked"),
        }
    }
}
impl std::error::Error for SqliteTenantError {}
impl From<io::Error> for SqliteTenantError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<rusqlite::Error> for SqliteTenantError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// Trusted in-process SQLite connection permanently bound to one tenant file.
/// Never accept a filesystem path from an untrusted database client.
pub struct SqliteTenantDatabase {
    tenant_id: String,
    path: PathBuf,
    connection: Connection,
    allowed_operations: HashSet<String>,
}

impl SqliteTenantDatabase {
    pub fn open(root: impl AsRef<Path>, tenant_id: &str) -> Result<Self, SqliteTenantError> {
        Self::open_with_operations(root, tenant_id, &[])
    }

    /// Open a tenant-bound SQLite adapter with an exact statement-level
    /// operation allow-list. The raw connection is private; application queries
    /// must use the classified methods on this object.
    pub fn open_with_operations(
        root: impl AsRef<Path>,
        tenant_id: &str,
        allowed_operations: &[String],
    ) -> Result<Self, SqliteTenantError> {
        validate_tenant_id(tenant_id)?;
        if allowed_operations
            .iter()
            .any(|op| !matches!(op.as_str(), "read" | "write" | "delete"))
        {
            return Err(SqliteTenantError::Sqlite(rusqlite::Error::InvalidQuery));
        }
        fs::create_dir_all(root.as_ref())?;
        let root = fs::canonicalize(root.as_ref())?;
        let revocation_marker = root.join("revoked").join(format!("{tenant_id}.revoked"));
        if revocation_marker.exists() {
            return Err(SqliteTenantError::Revoked);
        }
        let tenant_dir = root.join(tenant_id);
        match fs::create_dir(&tenant_dir) {
            Ok(()) => set_private_dir_permissions(&tenant_dir)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let metadata = fs::symlink_metadata(&tenant_dir)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SqliteTenantError::UnsafePath);
        }
        let tenant_dir = fs::canonicalize(&tenant_dir)?;
        set_private_dir_permissions(&tenant_dir)?;
        if !tenant_dir.starts_with(&root) {
            return Err(SqliteTenantError::UnsafePath);
        }

        let path = tenant_dir.join(DATABASE_FILE);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                drop(file);
                set_private_file_permissions(&path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SqliteTenantError::UnsafePath);
        }
        set_private_file_permissions(&path)?;
        let canonical_path = fs::canonicalize(&path)?;
        if !canonical_path.starts_with(&tenant_dir) {
            return Err(SqliteTenantError::UnsafePath);
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_FULL_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = Connection::open_with_flags(&canonical_path, flags)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA secure_delete = ON; PRAGMA synchronous = FULL;"
        )?;
        let _: String = connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        let allowed = allowed_operations.iter().cloned().collect::<HashSet<_>>();
        Ok(Self {
            tenant_id: tenant_id.to_owned(),
            path: canonical_path,
            connection,
            allowed_operations: allowed,
        })
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Execute exactly one classified SQL statement through the tenant policy.
    /// The raw rusqlite connection is intentionally not public, so application
    /// code cannot bypass this boundary through a prepared statement handle.
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize, SqliteTenantError> {
        self.authorize_statement(sql, crate::operation_policy::Operation::Write)?;
        Ok(self.connection.execute(sql, params)?)
    }

    pub fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<T, SqliteTenantError>
    where
        P: Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.authorize_statement(sql, crate::operation_policy::Operation::Read)?;
        Ok(self.connection.query_row(sql, params, f)?)
    }

    pub fn query<T, P, F>(
        &self,
        sql: &str,
        params: P,
        mut f: F,
    ) -> Result<Vec<T>, SqliteTenantError>
    where
        P: Params,
        F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.authorize_statement(sql, crate::operation_policy::Operation::Read)?;
        let mut statement = self.connection.prepare(sql)?;
        let rows = statement.query_map(params, |row| f(row))?;
        let mut output = Vec::new();
        for row in rows {
            output.push(row?);
        }
        Ok(output)
    }

    pub fn execute_delete<P: Params>(
        &self,
        sql: &str,
        params: P,
    ) -> Result<usize, SqliteTenantError> {
        self.authorize_statement(sql, crate::operation_policy::Operation::Delete)?;
        Ok(self.connection.execute(sql, params)?)
    }

    fn authorize_statement(
        &self,
        sql: &str,
        expected: crate::operation_policy::Operation,
    ) -> Result<(), SqliteTenantError> {
        let actual = crate::operation_policy::classify_sql(sql)
            .map_err(|_| SqliteTenantError::Sqlite(rusqlite::Error::InvalidQuery))?;
        if actual != expected {
            return Err(SqliteTenantError::Sqlite(rusqlite::Error::InvalidQuery));
        }
        if !self.allowed_operations.is_empty() && !self.allowed_operations.contains(actual.as_str())
        {
            return Err(SqliteTenantError::Sqlite(rusqlite::Error::InvalidQuery));
        }
        Ok(())
    }

    /// Internal-only access for migrations and unit tests. External application
    /// crates must use execute/query_row/execute_delete above.
    fn connection(&self) -> &Connection {
        &self.connection
    }
}

pub fn validate_tenant_id(id: &str) -> Result<(), SqliteTenantError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SqliteTenantError::InvalidTenantId);
    }
    Ok(())
}
#[cfg(unix)]
fn set_private_dir_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
#[cfg(windows)]
fn set_private_dir_permissions(path: &Path) -> io::Result<()> {
    use std::process::Command;
    let sid = current_windows_user_sid()?;
    let status = Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(OI)(CI)F"))
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "could not apply owner-only ACL to SQLite tenant directory",
        ));
    }
    Ok(())
}
#[cfg(all(not(unix), not(windows)))]
fn set_private_dir_permissions(_: &Path) -> io::Result<()> {
    Ok(())
}
#[cfg(unix)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}
#[cfg(windows)]
fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    use std::process::Command;
    let sid = current_windows_user_sid()?;
    let status = Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:F"))
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "could not apply owner-only ACL to SQLite tenant file",
        ));
    }
    Ok(())
}
#[cfg(all(not(unix), not(windows)))]
fn set_private_file_permissions(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn current_windows_user_sid() -> io::Result<String> {
    use std::process::Command;
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "could not determine current Windows service SID",
        ));
    }
    let line = String::from_utf8_lossy(&output.stdout);
    let sid = line
        .split(',')
        .nth(1)
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| value.starts_with("S-1-") && value.len() <= 184)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "whoami did not return a valid Windows SID",
            )
        })?;
    Ok(sid.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn tenant_files_are_physically_separate() {
        let root = tempdir().unwrap();
        let a = SqliteTenantDatabase::open(root.path(), "tenant-a").unwrap();
        let b = SqliteTenantDatabase::open(root.path(), "tenant-b").unwrap();
        a.connection()
            .execute_batch(
                "CREATE TABLE records(value TEXT); INSERT INTO records VALUES ('A-only');",
            )
            .unwrap();
        b.connection()
            .execute_batch(
                "CREATE TABLE records(value TEXT); INSERT INTO records VALUES ('B-only');",
            )
            .unwrap();
        let av: String = a
            .connection()
            .query_row("SELECT value FROM records", [], |r| r.get(0))
            .unwrap();
        let bv: String = b
            .connection()
            .query_row("SELECT value FROM records", [], |r| r.get(0))
            .unwrap();
        assert_eq!(av, "A-only");
        assert_eq!(bv, "B-only");
        assert_ne!(a.path(), b.path());
    }
    #[test]
    fn revoked_tenant_marker_blocks_new_database_opens() {
        let root = tempdir().unwrap();
        fs::create_dir_all(root.path().join("revoked")).unwrap();
        fs::write(root.path().join("revoked/tenant-a.revoked"), b"revoked\\n").unwrap();
        assert!(matches!(
            SqliteTenantDatabase::open(root.path(), "tenant-a"),
            Err(SqliteTenantError::Revoked)
        ));
    }

    #[test]
    fn rejects_traversal_and_invalid_ids() {
        for id in ["", "../escape", "a/b", ".", "tenant with spaces"] {
            assert!(matches!(
                validate_tenant_id(id),
                Err(SqliteTenantError::InvalidTenantId)
            ));
        }
        assert!(validate_tenant_id(&"x".repeat(65)).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_tenant_directory() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), root.path().join("tenant-a")).unwrap();
        assert!(matches!(
            SqliteTenantDatabase::open(root.path(), "tenant-a"),
            Err(SqliteTenantError::UnsafePath)
        ));
    }
    #[cfg(unix)]
    #[test]
    fn storage_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir().unwrap();
        let db = SqliteTenantDatabase::open(root.path(), "tenant-a").unwrap();
        assert_eq!(
            fs::metadata(db.path().parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(db.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn sqlite_adapter_enforces_read_write_delete_allowlist() {
        let root = tempdir().unwrap();
        {
            let db = SqliteTenantDatabase::open(root.path(), "policy-tenant").unwrap();
            db.connection()
                .execute_batch(
                    "CREATE TABLE records(value TEXT); INSERT INTO records VALUES ('seed');",
                )
                .unwrap();
        }
        let read_only = SqliteTenantDatabase::open_with_operations(
            root.path(),
            "policy-tenant",
            &["read".to_owned()],
        )
        .unwrap();
        assert!(read_only
            .query_row::<String, _, _>("SELECT value FROM records", [], |r| r.get(0))
            .is_ok());
        assert!(read_only
            .execute("INSERT INTO records(value) VALUES ('blocked')", [])
            .is_err());
        assert!(read_only.execute_delete("DELETE FROM records", []).is_err());
        assert!(read_only
            .execute("CREATE TABLE forbidden(value TEXT)", [])
            .is_err());
    }

    #[test]
    fn sqlite_write_and_delete_are_independently_enforced() {
        let root = tempdir().unwrap();
        {
            let db = SqliteTenantDatabase::open(root.path(), "split-tenant").unwrap();
            db.connection().execute_batch("CREATE TABLE records(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO records(value) VALUES ('seed');").unwrap();
        }
        let write_only = SqliteTenantDatabase::open_with_operations(
            root.path(),
            "split-tenant",
            &["write".into()],
        )
        .unwrap();
        assert!(write_only
            .execute("INSERT INTO records(value) VALUES ('write')", [])
            .is_ok());
        assert!(write_only
            .execute_delete("DELETE FROM records", [])
            .is_err());
        assert!(write_only
            .query_row::<String, _, _>("SELECT value FROM records LIMIT 1", [], |row| row.get(0))
            .is_err());

        let delete_only = SqliteTenantDatabase::open_with_operations(
            root.path(),
            "split-tenant",
            &["delete".into()],
        )
        .unwrap();
        assert!(delete_only
            .execute_delete("DELETE FROM records WHERE id = 1", [])
            .is_ok());
        assert!(delete_only
            .execute("INSERT INTO records(value) VALUES ('blocked')", [])
            .is_err());
    }
}

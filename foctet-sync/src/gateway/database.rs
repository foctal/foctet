//! Each row contains a fixed-width revision prefix and a base64 mailbox.
//! A single conditional UPDATE atomically changes receipts, payloads and cursors.
use super::{Backend, Error, Id, STATE_LIMIT};
use base64::{Engine as _, engine::general_purpose::STANDARD};

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS foctet_sync_v1 (namespace VARCHAR(32) PRIMARY KEY NOT NULL, payload TEXT NOT NULL)";
const MYSQL_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS foctet_sync_v1 (namespace CHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY, payload MEDIUMTEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL) ENGINE=InnoDB";
const ENGINE: &str = "SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='foctet_sync_v1'";
const GET: &str =
    "SELECT payload FROM foctet_sync_v1 WHERE namespace=? AND length(payload)<=699068";
const INSERT: &str = "INSERT INTO foctet_sync_v1 (payload,namespace) VALUES (?,?)";
const UPDATE: &str =
    "UPDATE foctet_sync_v1 SET payload=? WHERE namespace=? AND substr(payload,1,16)=?";
fn arguments(ns: Id, rev: u64, b: &[u8]) -> Result<Vec<String>, Error> {
    if b.len() > STATE_LIMIT {
        return Err(Error::Quota);
    }
    let next = rev.checked_add(1).ok_or(Error::Quota)?;
    let mut value = format!("{next:016x}");
    STANDARD.encode_string(b, &mut value);
    let mut args = vec![value, hex::encode(ns)];
    if rev != 0 {
        args.push(format!("{rev:016x}"));
    }
    Ok(args)
}
fn unpack(s: &str) -> Result<(u64, Vec<u8>), Error> {
    let (v, data) = s.split_at_checked(16).ok_or(Error::Storage)?;
    let rev = u64::from_str_radix(v, 16).map_err(|_| Error::Storage)?;
    if rev == 0 || data.len() > STATE_LIMIT.div_ceil(3) * 4 {
        return Err(Error::Storage);
    }
    let bytes = STANDARD.decode(data).map_err(|_| Error::Storage)?;
    if bytes.len() > STATE_LIMIT {
        return Err(Error::Storage);
    }
    Ok((rev, bytes))
}

#[cfg(feature = "sql")]
mod native {
    use super::*;
    use sqlx::{AnyPool, Row};
    /// SQLx authoritative primary for SQLite, MySQL/MariaDB and PostgreSQL.
    #[derive(Clone)]
    pub struct SqlBackend {
        pool: AnyPool,
        postgres: bool,
    }
    impl SqlBackend {
        /// Creates or reopens a local SQLite file. Its path must be valid UTF-8.
        pub async fn open_sqlite(path: &std::path::Path) -> Result<Self, Error> {
            let filename = path
                .to_str()
                .filter(|name| !name.is_empty())
                .ok_or(Error::Invalid)?;
            let encoded =
                percent_encoding::utf8_percent_encode(filename, percent_encoding::NON_ALPHANUMERIC);
            Self::open(&format!("sqlite:{encoded}?mode=rwc")).await
        }

        /// Connects to a primary, creates the v1 table, and checks the MySQL engine.
        /// Configure verified TLS and credentials in the application's secret store.
        pub async fn open(url: &str) -> Result<Self, Error> {
            let scheme = url.split(':').next().ok_or(Error::Invalid)?;
            if !matches!(scheme, "sqlite" | "postgres" | "postgresql" | "mysql") {
                return Err(Error::Invalid);
            }
            sqlx::any::install_default_drivers();
            let sqlite = scheme == "sqlite";
            let options: sqlx::any::AnyConnectOptions = url.parse().map_err(|_| Error::Invalid)?;
            let url = &options.database_url;
            let memory = sqlite
                && (url.path() == ":memory:"
                    || url
                        .query_pairs()
                        .any(|(key, value)| key == "mode" && value == "memory"));
            let pool = if memory {
                // A named private in-memory database also belongs to one connection.
                sqlx::any::AnyPoolOptions::new()
                    .max_connections(1)
                    .idle_timeout(None)
                    .max_lifetime(None)
                    .test_before_acquire(false)
            } else {
                sqlx::any::AnyPoolOptions::new().max_connections(4)
            }
            .after_connect(move |conn, _| {
                Box::pin(async move {
                    if sqlite {
                        sqlx::query("PRAGMA synchronous=FULL").execute(conn).await?;
                    }
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .map_err(|_| Error::Storage)?;
            sqlx::query(sqlx::AssertSqlSafe(if scheme == "mysql" {
                MYSQL_SCHEMA
            } else {
                SCHEMA
            }))
            .execute(&pool)
            .await
            .map_err(|_| Error::Storage)?;
            if scheme == "mysql" {
                let row = sqlx::query(sqlx::AssertSqlSafe(ENGINE))
                    .fetch_one(&pool)
                    .await
                    .map_err(|_| Error::Storage)?;
                if !row
                    .try_get::<String, _>(0)
                    .map_err(|_| Error::Storage)?
                    .eq_ignore_ascii_case("innodb")
                {
                    return Err(Error::Storage);
                }
            }
            Ok(Self {
                pool,
                postgres: matches!(scheme, "postgres" | "postgresql"),
            })
        }
        /// Closes pooled connections, including clones.
        pub async fn close(&self) {
            self.pool.close().await;
        }
    }
    impl Backend for SqlBackend {
        async fn load(&mut self, ns: Id) -> Result<Option<(u64, Vec<u8>)>, Error> {
            let sql = if self.postgres {
                "SELECT payload FROM foctet_sync_v1 WHERE namespace=$1 AND length(payload)<=699068"
            } else {
                GET
            };
            let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(hex::encode(ns))
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| Error::Storage)?;
            row.map(|r| unpack(&r.try_get::<String, _>(0).map_err(|_| Error::Storage)?))
                .transpose()
        }
        async fn swap(&mut self, ns: Id, rev: u64, b: &[u8]) -> Result<bool, Error> {
            let sql = match (self.postgres, rev == 0) {
                (true, true) => {
                    "INSERT INTO foctet_sync_v1 (payload,namespace) VALUES ($1,$2) ON CONFLICT(namespace) DO NOTHING"
                }
                (true, false) => {
                    "UPDATE foctet_sync_v1 SET payload=$1 WHERE namespace=$2 AND substr(payload,1,16)=$3"
                }
                (false, true) => INSERT,
                (false, false) => UPDATE,
            };
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for arg in arguments(ns, rev, b)? {
                q = q.bind(arg);
            }
            match q.execute(&self.pool).await {
                Ok(r) => match r.rows_affected() {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(Error::Storage),
                },
                Err(sqlx::Error::Database(e)) if rev == 0 && e.is_unique_violation() => Ok(false),
                Err(_) => Err(Error::Storage),
            }
        }
    }
}
#[cfg(feature = "sql")]
pub use native::SqlBackend;

#[cfg(feature = "worker-storage")]
mod worker {
    use super::*;
    use foctet_storage_wire::{
        Dialect, Statement,
        database::{DriverError, TextDriver},
    };
    /// D1 or libSQL/Turso through the existing Worker TextDriver interface.
    pub struct WorkerBackend<D>(D);
    impl<D: TextDriver> WorkerBackend<D> {
        /// Installs the mailbox schema on the authoritative database binding.
        pub async fn open(mut driver: D) -> Result<Self, Error> {
            let mysql = matches!(driver.dialect(), Dialect::Mysql);
            driver
                .execute(Statement {
                    sql: if mysql { MYSQL_SCHEMA } else { SCHEMA },
                    args: vec![],
                })
                .await
                .map_err(|_| Error::Storage)?;
            if mysql {
                let r = driver
                    .execute(Statement {
                        sql: ENGINE,
                        args: vec![],
                    })
                    .await
                    .map_err(|_| Error::Storage)?;
                if !matches!(&r.rows[..],[row] if row.len()==1 && row[0].eq_ignore_ascii_case("innodb"))
                {
                    return Err(Error::Storage);
                }
            }
            Ok(Self(driver))
        }
    }
    impl<D: TextDriver> Backend for WorkerBackend<D> {
        async fn load(&mut self, ns: Id) -> Result<Option<(u64, Vec<u8>)>, Error> {
            let r = self
                .0
                .execute(Statement {
                    sql: GET,
                    args: vec![hex::encode(ns)],
                })
                .await
                .map_err(|_| Error::Storage)?;
            match &r.rows[..] {
                [] => Ok(None),
                [row] if row.len() == 1 => Ok(Some(unpack(&row[0])?)),
                _ => Err(Error::Storage),
            }
        }
        async fn swap(&mut self, ns: Id, rev: u64, b: &[u8]) -> Result<bool, Error> {
            let sql = if rev != 0 {
                UPDATE
            } else if matches!(self.0.dialect(), Dialect::Libsql) {
                "INSERT INTO foctet_sync_v1 (payload,namespace) VALUES (?,?) ON CONFLICT(namespace) DO NOTHING"
            } else {
                INSERT
            };
            match self
                .0
                .execute(Statement {
                    sql,
                    args: arguments(ns, rev, b)?,
                })
                .await
            {
                Ok(r) if r.rows.is_empty() => match r.affected_rows {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(Error::Storage),
                },
                Err(DriverError::DuplicateKey) if rev == 0 => Ok(false),
                _ => Err(Error::Storage),
            }
        }
    }
}
#[cfg(feature = "worker-storage")]
pub use worker::WorkerBackend;

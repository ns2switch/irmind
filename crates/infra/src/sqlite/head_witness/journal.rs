//! Test transport for comparing `SQLite` FULL barriers with durable replacements.
use super::{AppError, CaseId, Mutex, Path, reconciliation, unavailable};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

pub(super) struct WitnessJournal(Mutex<Connection>);

impl WitnessJournal {
    pub(super) fn open(root: &Path) -> Result<Self, AppError> {
        let path = root.join("witness.sqlite3");
        let database = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| unavailable())?;
        database
            .busy_timeout(std::time::Duration::from_secs(30))
            .map_err(|_| unavailable())?;
        irmind_fs::private_file(&path).map_err(|_| unavailable())?;
        let mode = database
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
            .map_err(|_| unavailable())?;
        if mode != "wal" {
            return Err(unavailable());
        }
        database
            .execute_batch(
                "PRAGMA synchronous=FULL;
                 PRAGMA trusted_schema=OFF;
                 CREATE TABLE IF NOT EXISTS heads (
                    case_id TEXT PRIMARY KEY NOT NULL,
                    record BLOB NOT NULL CHECK(length(record) <= 256)
                 ) STRICT, WITHOUT ROWID;",
            )
            .map_err(|_| unavailable())?;
        irmind_fs::sync_directory(root).map_err(|_| unavailable())?;
        Ok(Self(Mutex::new(database)))
    }

    pub(super) fn read(&self, id: &CaseId) -> Result<Option<Vec<u8>>, AppError> {
        self.0
            .lock()
            .map_err(|_| unavailable())?
            .query_row(
                "SELECT CASE WHEN length(record) <= 256 THEN record ELSE NULL END
                 FROM heads WHERE case_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| reconciliation())
    }

    pub(super) fn write(&self, id: &CaseId, record: &[u8]) -> Result<(), AppError> {
        let _time = super::metrics::measure(super::metrics::Phase::JournalCommit);
        // The single statement is an atomic transaction. FULL synchronizes
        // its WAL commit before returning.
        self.0
            .lock()
            .map_err(|_| unavailable())?
            .execute(
                "INSERT INTO heads VALUES (?1, ?2)
                 ON CONFLICT(case_id) DO UPDATE SET record=excluded.record",
                params![id.as_str(), record],
            )
            .map_err(|_| unavailable())?;
        Ok(())
    }

    pub(super) fn ids(&self) -> Result<Vec<CaseId>, AppError> {
        let database = self.0.lock().map_err(|_| unavailable())?;
        let mut statement = database
            .prepare("SELECT case_id FROM heads ORDER BY case_id LIMIT 1000001")
            .map_err(|_| unavailable())?;
        let values = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|_| unavailable())?;
        let mut result = Vec::new();
        for value in values {
            if result.len() == 1_000_000 {
                return Err(unavailable());
            }
            result.push(
                CaseId::parse(&value.map_err(|_| reconciliation())?)
                    .map_err(|_| reconciliation())?,
            );
        }
        Ok(result)
    }
}

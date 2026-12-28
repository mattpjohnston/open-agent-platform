//! Read-only SQLite thread export using the server's transcript and secret checks.

use std::path::Path;

use oap_domain::ThreadId;
pub(crate) use oap_server::ThreadExportFormat as ExportFormat;
use oap_server::{SecretBackstop, export_thread_scrubbed};
use oap_store::SqliteEventStore;

/// Loads `thread_id` read-only from `db_path`, scrubs every output field through
/// `oap_server::SecretBackstop`, and formats it as Markdown or JSON.
pub(crate) fn export_thread(
    db_path: &Path,
    raw_thread_id: &str,
    format: ExportFormat,
) -> Result<String, String> {
    if !db_path.is_file() {
        return Err(format!(
            "database file not found: {} (pass --db <path>)",
            db_path.display()
        ));
    }

    let thread_id =
        ThreadId::new(raw_thread_id).map_err(|err| format!("invalid thread_id: {err}"))?;
    let store = SqliteEventStore::open_read_only(db_path)
        .map_err(|err| format!("failed to open database read-only: {err}"))?;

    export_thread_scrubbed(&store, &SecretBackstop::new(), &thread_id, format, None)
        .map(|result| result.content)
        .map_err(|err| err.to_string())
}

/// Writes exported content to `out_path` (creating parent directories if needed) or stdout.
pub(crate) fn write_export_output(rendered: &str, out_path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = out_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create output directory: {err}"))?;
        }
        std::fs::write(path, rendered)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    } else if rendered.ends_with('\n') {
        print!("{rendered}");
    } else {
        println!("{rendered}");
    }
    Ok(())
}

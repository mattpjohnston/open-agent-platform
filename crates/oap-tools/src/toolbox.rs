//! Unix `oap.toolbox.v1` runner. The host supplies the root, manifest and limits.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    hash::{BuildHasher, RandomState},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::{Instant, sleep, timeout},
};

pub const PROTOCOL: &str = "oap.toolbox.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub path: PathBuf,
    /// Lowercase hexadecimal digest from the host's approval record.
    pub sha256: String,
}

pub type ApprovalManifest = BTreeMap<String, Approval>;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
}

#[derive(Debug, Error)]
pub enum ToolboxError {
    #[error("tool has no host approval")]
    Unapproved,
    #[error("tool must be a regular executable inside the toolbox root")]
    InvalidExecutable,
    #[error("tool differs from its approved digest")]
    DigestMismatch,
    #[error("tool exceeded its execution deadline")]
    Timeout,
    #[error("tool exceeded its {0} byte limit")]
    OutputLimit(&'static str),
    #[error("tool exited unsuccessfully")]
    Failed,
    #[error("invalid toolbox JSON")]
    Json(#[from] serde_json::Error),
    #[error("toolbox I/O failure")]
    Io(#[from] io::Error),
}

#[derive(Debug)]
pub struct Toolbox {
    root: PathBuf,
    manifest: ApprovalManifest,
    limits: Limits,
}

impl Toolbox {
    pub fn new(
        root: &Path,
        manifest: ApprovalManifest,
        limits: Limits,
    ) -> Result<Self, ToolboxError> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(ToolboxError::InvalidExecutable);
        }
        Ok(Self {
            root,
            manifest,
            limits,
        })
    }

    pub async fn describe(&self, name: &str) -> Result<Value, ToolboxError> {
        self.run(name, "describe", &serde_json::json!({})).await
    }

    pub async fn execute(&self, name: &str, input: &Value) -> Result<Value, ToolboxError> {
        self.run(name, "execute", input).await
    }

    async fn run(&self, name: &str, action: &str, input: &Value) -> Result<Value, ToolboxError> {
        let approval = self
            .manifest
            .get(name)
            .ok_or(ToolboxError::Unapproved)?
            .clone();
        let root = self.root.clone();
        let executable = tokio::task::spawn_blocking(move || Snapshot::verified(&root, &approval))
            .await
            .map_err(io::Error::other)??;
        let mut request = serde_json::to_vec(input)?;
        request.push(b'\n');
        let mut command = Command::new(&executable.0);
        command
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TOOLBOX_ACTION", action)
            .env("TOOLBOX_PROTOCOL", PROTOCOL)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let started = Instant::now();
        let mut child = loop {
            if started.elapsed() >= self.limits.timeout {
                return Err(ToolboxError::Timeout);
            }
            match command.spawn() {
                Ok(child) => break child,
                // A concurrent fork can hold the snapshot writer until exec closes it.
                // ETXTBSY means our executable never started.
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {
                    sleep(Duration::from_millis(1)).await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let mut stdin = child.stdin.take().ok_or(ToolboxError::Failed)?;
        let stdout = child.stdout.take().ok_or(ToolboxError::Failed)?;
        let stderr = child.stderr.take().ok_or(ToolboxError::Failed)?;
        let exchange = async {
            let send = async move {
                stdin.write_all(&request).await?;
                Ok::<_, ToolboxError>(())
            };
            let ((), bytes, _) = tokio::try_join!(
                send,
                read_bounded(stdout, self.limits.stdout_bytes, "stdout"),
                read_bounded(stderr, self.limits.stderr_bytes, "stderr"),
            )?;
            if !child.wait().await?.success() {
                return Err(ToolboxError::Failed);
            }
            Ok(bytes)
        };
        let remaining = self.limits.timeout.saturating_sub(started.elapsed());
        match timeout(remaining, exchange)
            .await
            .unwrap_or(Err(ToolboxError::Timeout))
        {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) => {
                if let Some(group) = child.id() {
                    let _ = Command::new("/bin/kill")
                        .env_clear()
                        .args(["-KILL", "--", &format!("-{group}")])
                        .stderr(Stdio::null())
                        .status()
                        .await;
                    let _ = child.kill().await;
                }
                Err(error)
            }
        }
    }
}

async fn read_bounded(
    stream: impl AsyncRead + Unpin,
    limit: u64,
    name: &'static str,
) -> Result<Vec<u8>, ToolboxError> {
    let mut bytes = Vec::new();
    let count = stream
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if count as u64 > limit {
        return Err(ToolboxError::OutputLimit(name));
    }
    Ok(bytes)
}

// Execute the verified bytes even if the original is replaced between hashing and spawn.
struct Snapshot(PathBuf);

impl Snapshot {
    fn verified(root: &Path, approval: &Approval) -> Result<Self, ToolboxError> {
        if !approval
            .path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(ToolboxError::InvalidExecutable);
        }
        let path = root.join(&approval.path).canonicalize()?;
        if !path.starts_with(root)
            || crate::is_mcp_config(&approval.path)
            || crate::is_mcp_config(&path)
            || !path.is_file()
            || path.metadata()?.permissions().mode() & 0o111 == 0
        {
            return Err(ToolboxError::InvalidExecutable);
        }
        let mut source = File::open(path)?;
        let nonce = RandomState::new().hash_one(std::process::id());
        let temp = std::env::temp_dir()
            .canonicalize()?
            .join(format!("oap-tool-{nonce:x}"));
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let snapshot = Self(temp);
        let mut digest = Sha256::new();
        let mut buffer = [0; 8192];
        loop {
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
            file.write_all(&buffer[..count])?;
        }
        if HEXLOWER.encode(&digest.finalize()) != approval.sha256 {
            return Err(ToolboxError::DigestMismatch);
        }
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
        Ok(snapshot)
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

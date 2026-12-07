use anyhow::{Context, Result, ensure};
use milu::script::{Program, Type};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncWriteExt, BufWriter},
    sync::mpsc::{Receiver, Sender, WeakSender, channel},
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    context::ContextProps,
    rules::script_ext::{compile_script, script_globals},
};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Format {
    Json,
    Script(String),
}
impl Format {
    async fn create(&self) -> Result<Box<dyn Formater>> {
        match self {
            Self::Json => Ok(Box::new(JsonFormater)),
            Self::Script(s) => Ok(Box::new(ScriptFormater::new(s).await?)),
            // _ => bail!("not implemented"),
        }
    }
}

#[async_trait::async_trait]
trait Formater: Send + Sync {
    async fn to_string(&self, e: Arc<ContextProps>) -> Result<String>;
}

struct JsonFormater;
#[async_trait::async_trait]
impl Formater for JsonFormater {
    async fn to_string(&self, e: Arc<ContextProps>) -> Result<String> {
        serde_json::to_string(&e).context("deserializer failure")
    }
}

/// An access-log format script, compiled once at startup.
struct ScriptFormater(Program);
impl ScriptFormater {
    async fn new(s: &str) -> Result<Self> {
        let program = compile_script(s).context("fail to compile")?;
        let rtype = program.output_type();
        ensure!(
            *rtype == Type::String,
            "log script type mismatch: required string, got {}\nsnippet: {}",
            rtype,
            s
        );
        // Smoke-test it on an empty request.
        program.eval(&script_globals(Default::default())).await?;
        Ok(Self(program))
    }
}
#[async_trait::async_trait]
impl Formater for ScriptFormater {
    async fn to_string(&self, e: Arc<ContextProps>) -> Result<String> {
        let v = self.0.eval(&script_globals(e)).await?;
        Ok(v.try_into()?)
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AccessLog {
    path: PathBuf,
    #[serde(with = "serde_yaml_ng::with::singleton_map_recursive")]
    format: Format,
    #[serde(skip)]
    tx: Option<Sender<Option<Arc<ContextProps>>>>,
    #[serde(skip)]
    cancel: Option<CancellationToken>,
}

impl Clone for AccessLog {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            format: self.format.clone(),
            tx: None,
            cancel: None,
        }
    }
}

impl PartialEq for AccessLog {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.format == other.format
    }
}

impl Eq for AccessLog {}

impl Drop for AccessLog {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
    }
}

impl AccessLog {
    pub async fn validate(&self) -> Result<()> {
        ensure!(
            !self.path.as_os_str().is_empty(),
            "accessLog path cannot be empty"
        );
        if let Ok(meta) = tokio::fs::metadata(&self.path).await {
            ensure!(
                !meta.is_dir(),
                "accessLog path is a directory: {}",
                self.path.display()
            );
        }
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure!(
                parent.exists(),
                "accessLog parent directory does not exist: {}",
                parent.display()
            );
        }
        let _ = self.format.create().await?;
        Ok(())
    }

    pub async fn init(&mut self) -> Result<()> {
        let path = self.path.to_owned();
        drop(log_open(&path).await?);
        let (tx, rx) = channel(100);
        let cancel = CancellationToken::new();
        self.tx = Some(tx.clone());
        self.cancel = Some(cancel.clone());
        let format = self.format.create().await?;
        tokio::spawn(async move {
            if let Err(e) = log_thread(format, rx, path).await {
                error!("Access log thread failed: {} cause: {:?}", e, e.source());
            }
        });
        tokio::spawn(signal_watch(tx.downgrade(), cancel));
        Ok(())
    }

    #[cfg(feature = "metrics")]
    pub async fn reopen(&self) -> Result<()> {
        self.tx
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("access log not initialized"))?
            .send(None)
            .await
            .context("enqueue log")
    }

    pub async fn write(&self, e: Arc<ContextProps>) -> Result<()> {
        self.tx
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("access log not initialized"))?
            .send(Some(e))
            .await
            .context("enqueue log")
    }
}

async fn log_open(path: &Path) -> Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .await
        .with_context(|| format!("failed to log open file: {}", path.display()))
}

async fn log_thread(
    format: Box<dyn Formater>,
    mut rx: Receiver<Option<Arc<ContextProps>>>,
    path: PathBuf,
) -> Result<()> {
    let mut stream = BufWriter::new(log_open(&path).await?);
    loop {
        let Some(e) = rx.recv().await else {
            // All senders are gone: the server is shutting down.
            stream.flush().await.context("flush")?;
            stream.shutdown().await.context("shutdown")?;
            return Ok(());
        };
        if let Some(e) = e {
            let mut line = format.to_string(e).await.context("deserializer error")?;
            line += "\r\n";
            stream
                .write_all(line.as_bytes())
                .await
                .context("log write error")?;
            // Batch bursts, but do not hold entries back once the queue drains.
            if rx.is_empty() {
                stream.flush().await.context("flush")?;
            }
        } else {
            info!("log rotate");
            stream.flush().await.context("flush")?;
            stream.shutdown().await.context("shutdown")?;
            stream = BufWriter::new(log_open(&path).await?);
        }
    }
}

#[cfg(target_os = "windows")]
async fn signal_watch(_tx: WeakSender<Option<Arc<ContextProps>>>, _cancel: CancellationToken) {}

#[cfg(not(target_os = "windows"))]
async fn signal_watch(tx: WeakSender<Option<Arc<ContextProps>>>, cancel: CancellationToken) {
    let mut stream = signal(SignalKind::user_defined1()).unwrap();
    loop {
        let e = tokio::select! {
            _ = cancel.cancelled() => return,
            e = stream.recv() => e,
        };
        if e.is_some() {
            // A weak sender, so this task does not keep the log channel open.
            let Some(tx) = tx.upgrade() else { return };
            let _ = tx.send(None).await;
        } else {
            error!("signal watch ends");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    fn start(
        path: &Path,
    ) -> (
        Sender<Option<Arc<ContextProps>>>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let (tx, rx) = channel(100);
        let path = path.to_owned();
        let handle = tokio::spawn(log_thread(Box::new(JsonFormater), rx, path));
        (tx, handle)
    }

    #[tokio::test]
    async fn entry_is_flushed_without_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let (tx, _handle) = start(&path);
        tx.send(Some(Arc::new(ContextProps::default())))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            while std::fs::read_to_string(&path)
                .unwrap_or_default()
                .is_empty()
            {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("entry was not flushed to the file");
    }

    #[tokio::test]
    async fn entries_are_flushed_when_logger_shuts_down() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let (tx, handle) = start(&path);
        for _ in 0..3 {
            tx.send(Some(Arc::new(ContextProps::default())))
                .await
                .unwrap();
        }
        drop(tx);
        handle.await.unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
    }
}

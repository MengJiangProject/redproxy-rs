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
    sync::mpsc::{Receiver, Sender, channel},
};
use tracing::{error, info};

#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    context::ContextProps,
    rules::script_ext::{compile_script, script_globals},
};

#[derive(Serialize, Deserialize, Debug)]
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
}

impl AccessLog {
    pub async fn init(&mut self) -> Result<()> {
        let path = self.path.to_owned();
        drop(log_open(&path).await?);
        let (tx, rx) = channel(100);
        self.tx = Some(tx.clone());
        let format = self.format.create().await?;
        tokio::spawn(async move {
            if let Err(e) = log_thread(format, rx, path).await {
                error!("Access log thread failed: {} cause: {:?}", e, e.source());
            }
        });
        tokio::spawn(signal_watch(tx));
        Ok(())
    }

    #[cfg(feature = "metrics")]
    pub async fn reopen(&self) -> Result<()> {
        self.tx
            .as_ref()
            .unwrap()
            .send(None)
            .await
            .context("enqueue log")
    }

    pub async fn write(&self, e: Arc<ContextProps>) -> Result<()> {
        self.tx
            .as_ref()
            .unwrap()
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
        let e = rx.recv().await.ok_or_else(|| anyhow::anyhow!("dequeue"))?;
        if let Some(e) = e {
            let mut line = format.to_string(e).await.context("deserializer error")?;
            line += "\r\n";
            stream
                .write(line.as_bytes())
                .await
                .context("log write error")?;
        } else {
            info!("log rotate");
            stream.flush().await.context("flush")?;
            stream.shutdown().await.context("shutdown")?;
            stream = BufWriter::new(log_open(&path).await?);
        }
    }
}

#[cfg(target_os = "windows")]
async fn signal_watch(_tx: Sender<Option<Arc<ContextProps>>>) {}

#[cfg(not(target_os = "windows"))]
async fn signal_watch(tx: Sender<Option<Arc<ContextProps>>>) {
    let mut stream = signal(SignalKind::user_defined1()).unwrap();
    loop {
        let e = stream.recv().await;
        if e.is_some() {
            tx.send(None).await.unwrap();
        } else {
            error!("signal watch ends");
            return;
        }
    }
}

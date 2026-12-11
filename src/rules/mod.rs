// Any sufficiently complicated C or Fortran program contains an ad hoc, informally-specified, bug-ridden, slow implementation of half of Common Lisp.  --Greenspun's tenth rule

mod filter;
mod rules_manager;
pub(crate) mod script_ext;
pub use crate::connectors::dynamic::{DynamicConnectorSpec, RuleBindings};
pub use rules_manager::{RuleDecision, RulesManager, preview_target_script};

use anyhow::{Context as AnyhowContext, Result, bail};
use milu::script::{Program, Type};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tracing::trace;

use crate::{connectors::Connector, context::Context};

pub fn from_config(cfg: &[Value]) -> Result<Vec<Arc<Rule>>> {
    let mut ret = Vec::with_capacity(cfg.len());
    for val in cfg {
        ret.push(serde_yaml_ng::from_value(val.clone()).with_context(|| "parse rule")?);
    }
    Ok(ret)
}

#[derive(Serialize, Deserialize)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// Name of a static connector (or `deny`). Exclusive with `targetScript`.
    #[serde(rename = "target", default, skip_serializing_if = "Option::is_none")]
    target_name: Option<String>,
    /// A Milu script returning a `Connector`. Exclusive with `target`.
    #[serde(
        rename = "targetScript",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    target_script: Option<String>,
    #[serde(skip)]
    pub target: Option<Arc<dyn Connector>>,
    #[serde(skip)]
    script: Option<ScriptTarget>,
    #[serde(rename = "filter")]
    filter_str: Option<String>,
    #[serde(skip)]
    filter: Option<filter::Filter>,
    #[serde(skip_deserializing)]
    stats: Arc<RuleStatistics>,
}

/// A compiled `targetScript` with the connectors it was bound to.
pub(crate) struct ScriptTarget {
    pub(crate) program: Program,
    pub(crate) bindings: Arc<RuleBindings>,
}

#[derive(Serialize, Default)]
pub struct RuleStatistics {
    // How many times evaluating `targetScript` (or building its connector) failed
    errors: AtomicU64,
    // Total execution count
    exec: AtomicU64,
    // Total execution time in nanoseconds
    time: AtomicU64,
    // How many time rule hits (is true)
    hits: AtomicU64,
}

impl RuleStatistics {
    /// Counts one failure of `targetScript` or of building its connector.
    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(feature = "metrics")]
use std::sync::OnceLock;

#[cfg(feature = "metrics")]
struct RulesMetrics {
    execute_count: prometheus::IntCounter,
    hit_count: prometheus::IntCounter,
    execute_time: prometheus::Histogram,
}

#[cfg(feature = "metrics")]
impl RulesMetrics {
    fn new() -> Self {
        Self {
            execute_count: prometheus::register_int_counter!(
                "rules_exec_count",
                "Number of all rules executions."
            )
            .unwrap(),
            hit_count: prometheus::register_int_counter!(
                "rules_hit_count",
                "Number of rules executions hits."
            )
            .unwrap(),
            execute_time: prometheus::register_histogram!(
                "rules_exec_time",
                "Rules execution time in seconds.",
                vec![
                    0.000_100, 0.000_250, 0.000_500, 0.000_750, 0.001_000, 0.002_500, 0.005_000,
                    0.007_500, 0.010_000, 0.025_000, 0.050_000, 0.075_000, 0.100_000, 0.250_000,
                    0.500_000, 0.750_000,
                ]
            )
            .unwrap(),
        }
    }
}

#[cfg(feature = "metrics")]
static RULES_METRICS: OnceLock<RulesMetrics> = OnceLock::new();

#[cfg(feature = "metrics")]
fn rules_metrics() -> &'static RulesMetrics {
    RULES_METRICS.get_or_init(RulesMetrics::new)
}

/// Compiles a `targetScript` and checks that it returns a `Connector`.
/// `label` names the script in errors.
pub fn compile_connector_script(src: &str, label: &str) -> Result<Program> {
    let program = script_ext::compile_routing_script(src)
        .with_context(|| format!("rule {label}: compile targetScript"))?;
    let want = Type::Enum(crate::connectors::script_schema::connector_enum());
    if *program.output_type() != want {
        bail!(
            "rule {label}: targetScript must return a Connector, got {}",
            program.output_type()
        );
    }
    Ok(program)
}

impl Rule {
    pub async fn init(&mut self) -> Result<()> {
        match (&self.target_name, &self.target_script) {
            (Some(_), Some(_)) => bail!(
                "rule {}: `target` and `targetScript` are mutually exclusive",
                self.label()
            ),
            (None, None) => bail!(
                "rule {}: one of `target` or `targetScript` is required",
                self.label()
            ),
            _ => {}
        }
        if let Some(s) = &self.filter_str {
            trace!("compiling filter: {:?}", s);
            let filter: filter::Filter = s.parse().with_context(|| "parse filter")?;
            filter.validate().await?;
            self.filter = Some(filter);
        }
        Ok(())
    }

    fn label(&self) -> String {
        match &self.name {
            Some(n) if !n.is_empty() => format!("{n:?}"),
            _ => "(unnamed)".to_owned(),
        }
    }

    /// Compiles `targetScript` and checks that it returns a `Connector`.
    /// Returns `None` for a rule with a static target.
    pub(crate) fn compile_target_script(&self) -> Result<Option<Program>> {
        let Some(src) = &self.target_script else {
            return Ok(None);
        };
        compile_connector_script(src, &self.label()).map(Some)
    }

    pub(crate) fn bind_script(&mut self, program: Program, bindings: Arc<RuleBindings>) {
        self.script = Some(ScriptTarget { program, bindings });
    }

    pub(crate) fn script(&self) -> Option<&ScriptTarget> {
        self.script.as_ref()
    }

    pub(crate) fn record_error(&self) {
        self.stats.record_error();
    }

    /// The statistics, shared with decisions that outlive the rule lock.
    pub(crate) fn stats(&self) -> Arc<RuleStatistics> {
        self.stats.clone()
    }

    /// How many times `targetScript` failed.
    pub fn error_count(&self) -> u64 {
        self.stats.errors.load(Ordering::Relaxed)
    }

    /// How many times the filter matched.
    pub fn hit_count(&self) -> u64 {
        self.stats.hits.load(Ordering::Relaxed)
    }

    pub async fn evaluate(&self, request: &Context) -> bool {
        trace!(
            "evaluate filter={:?} target={:?} script={}",
            self.filter_str,
            self.target_name,
            self.target_script.is_some()
        );
        self.stats.exec.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "metrics")]
        let timer = {
            rules_metrics().execute_count.inc();
            rules_metrics().execute_time.start_timer()
        };
        let t = Instant::now();
        let ret = if let Some(filter) = self.filter.as_ref() {
            match filter.evaluate(request).await {
                Ok(b) => b,
                Err(e) => {
                    trace!("error evaluating filter: {:?}", e);
                    false
                }
            }
        } else {
            true
        };
        let t = t.elapsed().as_nanos() as u64;
        #[cfg(feature = "metrics")]
        timer.stop_and_record();
        self.stats.time.fetch_add(t, Ordering::Relaxed);
        if ret {
            #[cfg(feature = "metrics")]
            rules_metrics().hit_count.inc();
            self.stats.hits.fetch_add(1, Ordering::Relaxed);
        }
        trace!("evaluation finished in {} ns", t);
        ret
    }

    /// Optional unique rule name.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The name of the rule's static target, if it has one.
    pub fn target_name(&self) -> Option<&str> {
        self.target_name.as_deref()
    }

    /// The rule's `targetScript` source, if it has one.
    pub fn target_script(&self) -> Option<&str> {
        self.target_script.as_deref()
    }

    /// Get the raw filter expression string, if any.
    pub fn filter_str(&self) -> Option<&str> {
        self.filter_str.as_deref()
    }
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("name", &self.name)
            .field("target_name", &self.target_name)
            .field("target_script", &self.target_script)
            .field(
                "target",
                if self.target.is_some() {
                    &"Some"
                } else {
                    &"None"
                },
            )
            .field("filter_str", &self.filter_str)
            .field("filter", &self.filter)
            .finish()
    }
}

use anyhow::{Context, Error, Result, anyhow, bail};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::{RwLock, RwLockReadGuard};

use crate::config::DynamicConnectorsConfig;
use crate::connectors::{
    Connector, ConnectorRegistry,
    dynamic::{
        DynamicConnectorSpec, EntryTable, RuleBindings, TemplateEntry, TlsProfileTable,
        next_dynamic_name,
    },
    script_schema::{
        BaseConnectorKind, DYNAMIC_VARIANTS, ENUM_NAME, ScriptConnector, build_config,
        merge_derive, parse_connector_value,
    },
};
use crate::context::{ContextProps, ContextRef};
use crate::rules::{Rule, RuleStatistics, script_ext::script_globals};

/// Outcome of rule evaluation: plain data, nothing is built or connected
/// while the rule locks are held.
#[derive(Clone)]
pub enum RuleDecision {
    Deny,
    Static {
        connector: Arc<dyn Connector>,
        /// Low-cardinality name for metrics.
        metric_label: String,
    },
    Dynamic {
        spec: DynamicConnectorSpec,
        bindings: Arc<RuleBindings>,
        /// Low-cardinality name for metrics.
        metric_label: String,
        /// The real upstream, for logs and the UI. Not for metrics.
        detail: String,
        /// Statistics of the rule that decided; a failure to build the
        /// connector counts as one of its `errors`.
        stats: Arc<RuleStatistics>,
    },
}

impl std::fmt::Debug for RuleDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deny => write!(f, "Deny"),
            Self::Static { metric_label, .. } => write!(f, "Static({metric_label})"),
            Self::Dynamic {
                metric_label,
                detail,
                ..
            } => write!(f, "Dynamic({metric_label}, {detail})"),
        }
    }
}

/// Manages rules and their evaluation
pub struct RulesManager {
    rules: RwLock<Vec<Arc<Rule>>>,
}

impl RulesManager {
    pub fn new() -> Self {
        Self {
            rules: RwLock::new(Vec::new()),
        }
    }

    /// Validate, compile, and bind connector targets without mutating live rules.
    ///
    /// `entries` describes the configured connectors (see
    /// [`crate::connectors::dynamic::build_entries`]); rules may not point at
    /// a template, and a `targetScript` can only name connectors and
    /// `tlsProfiles` that exist.
    pub async fn prepare_rules(
        mut rules: Vec<Arc<Rule>>,
        connectors: &ConnectorRegistry,
        entries: &EntryTable,
        tls_profiles: &TlsProfileTable,
        dynamic: &DynamicConnectorsConfig,
    ) -> Result<Vec<Arc<Rule>>, Error> {
        let mut seen = HashSet::new();
        for r in rules.iter() {
            if let Some(name) = r.name()
                && !name.is_empty()
                && !seen.insert(name.to_owned())
            {
                return Err(anyhow!("duplicate rule name: {}", name));
            }
        }

        // Initialize rules before putting them in Arc
        for r in rules.iter_mut() {
            if let Some(rule_mut) = Arc::get_mut(r) {
                rule_mut
                    .init()
                    .await
                    .with_context(|| "Failed to initialize rule")?;
            } else {
                return Err(anyhow!(
                    "Cannot get mutable reference to rule during initialization"
                ));
            }
        }

        // Assign connector targets to rules
        for r in rules.iter_mut() {
            let Some(rule_mut) = Arc::get_mut(r) else {
                return Err(anyhow!(
                    "Cannot get mutable reference to rule during target assignment"
                ));
            };
            if let Some(target) = rule_mut.target_name().map(str::to_owned) {
                if target == "deny" {
                    continue;
                }
                if entries.get(&target).is_some_and(|e| e.is_template) {
                    return Err(anyhow!(
                        "target {target} is a template connector; rules cannot use it directly (use Connector::Derive)"
                    ));
                }
                match connectors.get(&target) {
                    Some(t) => rule_mut.target = Some(t.clone()),
                    None => return Err(anyhow!("target not found: {}", target)),
                }
            } else if let Some(program) = rule_mut.compile_target_script()? {
                let label = rule_mut.name().unwrap_or("(unnamed)").to_owned();
                let bindings = bind_script(&program, connectors, entries, tls_profiles, dynamic)
                    .with_context(|| format!("rule {label:?}: targetScript"))?;
                rule_mut.bind_script(program, Arc::new(bindings));
            }
        }

        Ok(rules)
    }

    /// Atomically replace live rules with a previously prepared list.
    pub async fn commit_rules(&self, rules: Vec<Arc<Rule>>) {
        *self.rules.write().await = rules;
    }

    /// Set rules after initializing them with connectors
    pub async fn set_rules(
        &self,
        rules: Vec<Arc<Rule>>,
        connectors: &ConnectorRegistry,
        entries: &EntryTable,
        tls_profiles: &TlsProfileTable,
        dynamic: &DynamicConnectorsConfig,
    ) -> Result<(), Error> {
        let prepared =
            Self::prepare_rules(rules, connectors, entries, tls_profiles, dynamic).await?;
        self.commit_rules(prepared).await;
        Ok(())
    }

    /// Get read access to rules
    pub async fn rules(&self) -> RwLockReadGuard<'_, Vec<Arc<Rule>>> {
        self.rules.read().await
    }

    /// Evaluate rules against context. Locks are released before returning.
    ///
    /// An error (the first matching rule's `targetScript` failed) means the
    /// request has to be refused: evaluation does not continue with the next
    /// rule.
    pub async fn eval_rules(&self, ctx: &ContextRef) -> Result<RuleDecision> {
        let ctx = ctx.clone().read_owned().await;
        let rules = self.rules().await;
        for rule in rules.iter() {
            if rule.evaluate(&ctx).await {
                return decide(rule, &ctx)
                    .await
                    .inspect_err(|_| rule.record_error());
            }
        }
        Ok(RuleDecision::Deny)
    }
}

async fn decide(rule: &Rule, ctx: &crate::context::Context) -> Result<RuleDecision> {
    let Some(script) = rule.script() else {
        return Ok(match &rule.target {
            Some(c) => RuleDecision::Static {
                connector: c.clone(),
                metric_label: c.name().to_owned(),
            },
            None => RuleDecision::Deny,
        });
    };
    let value = script
        .program
        .eval(&script_globals(ctx.props().clone()))
        .await
        .with_context(|| format!("rule {:?}: targetScript failed", rule.name().unwrap_or("")))?;
    decide_value(&value, &script.bindings, rule.name(), &rule.stats())
}

/// Turns the `Connector` a `targetScript` returned into a decision. Builds
/// nothing and touches no connection: the connector is made later, outside
/// of every lock (or not at all, for a preview).
pub(crate) fn decide_value(
    value: &milu::script::Value,
    bindings: &Arc<RuleBindings>,
    rule_name: Option<&str>,
    stats: &Arc<RuleStatistics>,
) -> Result<RuleDecision> {
    let rule_label = rule_name.filter(|n| !n.is_empty());
    match parse_connector_value(value)? {
        ScriptConnector::Deny => Ok(RuleDecision::Deny),
        ScriptConnector::Static(name) => {
            let connector = bindings
                .static_connectors
                .get(&name)
                .ok_or_else(|| anyhow!("connector {name} is not bound to the rule"))?;
            Ok(RuleDecision::Static {
                connector: connector.clone(),
                metric_label: connector.name().to_owned(),
            })
        }
        ScriptConnector::Derive { base, tag, fields } => {
            let entry = bindings
                .templates
                .get(&base)
                .ok_or_else(|| anyhow!("base connector {base} is not bound to the rule"))?;
            let kind = entry
                .kind
                .ok_or_else(|| anyhow!(BaseConnectorKind::why_not_base(&entry.type_name)))?;
            kind.require_feature()?;
            let (merged, detail) = merge_derive(
                &entry.yaml,
                &entry.type_name,
                kind,
                &fields,
                &next_dynamic_name(),
            )?;
            let metric_label = tag
                .or_else(|| rule_label.map(str::to_owned))
                .unwrap_or_else(|| format!("dynamic:derive:{base}"));
            Ok(RuleDecision::Dynamic {
                spec: DynamicConnectorSpec {
                    kind,
                    base: Some(base),
                    merged,
                    tls_profile: None,
                },
                bindings: bindings.clone(),
                metric_label,
                detail,
                stats: stats.clone(),
            })
        }
        ScriptConnector::Build {
            kind,
            tag,
            tls_profile,
            fields,
        } => {
            if let Some(p) = &tls_profile
                && !bindings.tls_profiles.contains_key(p)
            {
                bail!("tlsProfile {p} is not bound to the rule");
            }
            let (merged, detail) = build_config(kind, &fields, &next_dynamic_name())?;
            let metric_label = tag
                .or_else(|| rule_label.map(str::to_owned))
                .unwrap_or_else(|| format!("dynamic:{}", kind.as_str()));
            Ok(RuleDecision::Dynamic {
                spec: DynamicConnectorSpec {
                    kind,
                    base: None,
                    merged,
                    tls_profile,
                },
                bindings: bindings.clone(),
                metric_label,
                detail,
                stats: stats.clone(),
            })
        }
    }
}

/// What a `targetScript` would do for a request, without doing it: nothing
/// is built, pooled or connected.
pub async fn preview_target_script(
    src: &str,
    props: Arc<ContextProps>,
    connectors: &ConnectorRegistry,
    entries: &EntryTable,
    tls_profiles: &TlsProfileTable,
    dynamic: &DynamicConnectorsConfig,
) -> Result<RuleDecision> {
    let program = crate::rules::compile_connector_script(src, "(preview)")?;
    let bindings = Arc::new(bind_script(
        &program,
        connectors,
        entries,
        tls_profiles,
        dynamic,
    )?);
    let value = program
        .eval(&script_globals(props))
        .await
        .context("targetScript failed")?;
    decide_value(&value, &bindings, None, &Arc::default())
}

/// Checks everything a compiled `targetScript` names and takes the
/// snapshot of the connectors it may use.
pub(crate) fn bind_script(
    program: &milu::script::Program,
    connectors: &ConnectorRegistry,
    entries: &EntryTable,
    tls_profiles: &TlsProfileTable,
    dynamic: &DynamicConnectorsConfig,
) -> Result<RuleBindings> {
    let mut bindings = RuleBindings::default();

    // Every variant that builds a connector needs `dynamicConnectors` and a
    // build that has the connector type.
    for variant in DYNAMIC_VARIANTS {
        if program.record_sites(ENUM_NAME, variant).next().is_none() {
            continue;
        }
        if !dynamic.enabled {
            bail!("Connector::{variant} is used but dynamicConnectors.enabled is false");
        }
        if let Some(kind) = BaseConnectorKind::from_variant_name(variant) {
            kind.require_feature()?;
            if let Some(names) = program.referenced_literals(ENUM_NAME, variant, Some("tlsProfile"))
            {
                for name in names {
                    let entry = tls_profiles.get(&**name).ok_or_else(|| {
                        anyhow!("Connector::{variant}: tlsProfile not found: {name}")
                    })?;
                    bindings
                        .tls_profiles
                        .insert(name.to_string(), entry.clone());
                }
            }
        }
    }

    if let Some(names) = program.referenced_literals(ENUM_NAME, "Static", None) {
        for name in names {
            if entries.get(&**name).is_some_and(|e| e.is_template) {
                bail!(
                    "Connector::Static(\"{name}\") names a template connector; use Connector::Derive"
                );
            }
            let c = connectors
                .get(&**name)
                .ok_or_else(|| anyhow!("Connector::Static: connector not found: {name}"))?;
            bindings
                .static_connectors
                .insert(name.to_string(), c.clone());
        }
    }

    let derives = program.referenced_literals(ENUM_NAME, "Derive", Some("base"));
    for site in program.record_sites(ENUM_NAME, "Derive") {
        if site.spread {
            bail!("Connector::Derive does not support `..` spread; write every field out");
        }
        for base in site.literals.get("base").into_iter().flatten() {
            let entry = base_entry(entries, base)?;
            let kind = entry
                .kind
                .ok_or_else(|| anyhow!(BaseConnectorKind::why_not_base(&entry.type_name)))?;
            kind.check_keys(site.keys.iter().map(|k| &**k))
                .with_context(|| format!("Connector::Derive base {base:?}"))?;
        }
    }
    for base in derives.into_iter().flatten() {
        let entry = base_entry(entries, base)?;
        if entry.kind.is_none() {
            bail!("{}", BaseConnectorKind::why_not_base(&entry.type_name));
        }
        bindings.templates.insert(base.to_string(), entry.clone());
    }
    Ok(bindings)
}

fn base_entry<'a>(entries: &'a EntryTable, base: &str) -> Result<&'a Arc<TemplateEntry>> {
    entries
        .get(base)
        .ok_or_else(|| anyhow!("Connector::Derive: base connector not found: {base}"))
}

impl Default for RulesManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::dynamic::build_entries;
    use crate::rules::from_config;

    fn rules(yaml: &str) -> Vec<Arc<Rule>> {
        let v: Vec<serde_yaml_ng::Value> = serde_yaml_ng::from_str(yaml).unwrap();
        from_config(&v).unwrap()
    }

    fn install_crypto() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// The `tlsProfiles` the tests use: `corp` and `other`.
    fn profiles() -> TlsProfileTable {
        install_crypto();
        ["corp", "other"]
            .into_iter()
            .map(|n| {
                let cfg = serde_yaml_ng::from_str("insecure: true\n").unwrap();
                (
                    n.to_owned(),
                    Arc::new(crate::connectors::dynamic::TlsProfileEntry::new(n, cfg).unwrap()),
                )
            })
            .collect()
    }

    /// Connectors (not initialized) and their entries from YAML.
    fn inventory(yaml: &str) -> (ConnectorRegistry, EntryTable) {
        let raw: Vec<serde_yaml_ng::Value> = serde_yaml_ng::from_str(yaml).unwrap();
        let registry = crate::connectors::from_config(&raw).unwrap();
        let entries = build_entries(&raw, &registry, &Default::default());
        (registry, entries)
    }

    async fn prepare(
        rules_yaml: &str,
        connectors_yaml: &str,
        dynamic: &DynamicConnectorsConfig,
    ) -> Result<Vec<Arc<Rule>>> {
        let (reg, entries) = inventory(connectors_yaml);
        RulesManager::prepare_rules(rules(rules_yaml), &reg, &entries, &profiles(), dynamic).await
    }

    const CONNECTORS_BASE: &str = "
- name: direct
- name: tpl_socks
  type: socks
  template: true
  server: 127.0.0.1
  port: 1
- name: tpl_direct
  type: direct
  template: true
- name: tpl_http
  type: http
  template: true
  server: 127.0.0.1
  port: 1
- name: plain_socks
  type: socks
  server: 127.0.0.1
  port: 2
- name: hx
  type: httpx
  server: 127.0.0.1
  port: 1
  protocol: { type: http/1.1 }
  tls: { insecure: true }
- name: lb
  type: loadbalance
  connectors: [direct]
";

    const HTTPX_TEMPLATES: &str = "
- name: tpl_hx
  type: httpx
  template: true
  server: 127.0.0.1
  port: 1
  protocol: { type: http/1.1 }
  tls: { insecure: true }
- name: tpl_hx2
  type: httpx
  template: true
  server: 127.0.0.1
  port: 1
  protocol: { type: h2 }
  tls: { insecure: true }
";

    const QUIC_TEMPLATE: &str = "
- name: tpl_quic
  type: quic
  template: true
  server: 127.0.0.1
  port: 1
  bind: '127.0.0.1:5555'
  tls: { insecure: true }
";

    const SSH_TEMPLATE: &str = "
- name: tpl_ssh
  type: ssh
  template: true
  server: 127.0.0.1
  port: 22
  username: u
  auth: { type: password, password: p }
";

    /// The connectors the tests use (the SSH one needs the `ssh` feature).
    fn connectors() -> String {
        let mut s = CONNECTORS_BASE.to_owned();
        s += HTTPX_TEMPLATES;
        if cfg!(feature = "quic") {
            s += QUIC_TEMPLATE;
        }
        if cfg!(feature = "ssh") {
            s += SSH_TEMPLATE;
        }
        s
    }

    async fn script_err(script: &str) -> String {
        let yaml = format!(
            "- targetScript: |\n    {}\n",
            script.replace('\n', "\n    ")
        );
        match prepare(&yaml, &connectors(), &Default::default()).await {
            Ok(_) => panic!("expected an error for {script}"),
            Err(e) => format!("{e:#}"),
        }
    }

    async fn script_ok(script: &str) -> Vec<Arc<Rule>> {
        let yaml = format!(
            "- targetScript: |\n    {}\n",
            script.replace('\n', "\n    ")
        );
        prepare(&yaml, &connectors(), &Default::default())
            .await
            .unwrap_or_else(|e| panic!("{script}: {e:#}"))
    }

    #[tokio::test]
    async fn duplicate_rule_names_are_rejected() {
        let e = prepare(
            "- name: a\n  target: deny\n- name: a\n  target: deny\n",
            "[]",
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("duplicate rule name"));
    }

    #[tokio::test]
    async fn unnamed_rules_do_not_conflict() {
        let out = prepare(
            "- target: deny\n- target: deny\n- name: x\n  target: deny\n",
            "[]",
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(out[2].name(), Some("x"));
        assert_eq!(out[0].name(), None);
    }

    #[tokio::test]
    async fn invalid_filter_and_missing_target_are_rejected() {
        let d = DynamicConnectorsConfig::default();
        assert!(
            prepare(
                "- filter: \"request.target.host ==\"\n  target: deny\n",
                "[]",
                &d
            )
            .await
            .is_err()
        );
        assert!(prepare("- target: nope\n", "[]", &d).await.is_err());
    }

    #[tokio::test]
    async fn target_and_target_script_are_exclusive_and_required() {
        let d = DynamicConnectorsConfig::default();
        let e = prepare(
            "- target: deny\n  targetScript: Connector::Deny\n",
            "[]",
            &d,
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("mutually exclusive"), "{e:#}");
        let e = prepare("- filter: \"true\"\n", "[]", &d).await.unwrap_err();
        assert!(format!("{e:#}").contains("is required"), "{e:#}");
    }

    #[tokio::test]
    async fn static_rules_cannot_target_templates() {
        let e = prepare("- target: tpl_socks\n", &connectors(), &Default::default())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("is a template connector"), "{e}");
        prepare(
            "- target: plain_socks\n",
            &connectors(),
            &Default::default(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn script_must_return_a_connector() {
        let e = script_err("\"x\"").await;
        assert!(e.contains("must return a Connector"), "{e}");
        let e = script_err("1 +").await;
        assert!(e.contains("compile targetScript"), "{e}");
    }

    #[tokio::test]
    async fn script_references_are_checked_at_load() {
        script_ok("Connector::Static(\"plain_socks\")").await;
        script_ok("Connector::Deny").await;
        let e = script_err("Connector::Static(\"nope\")").await;
        assert!(e.contains("connector not found: nope"), "{e}");
        let e = script_err("Connector::Static(\"tpl_socks\")").await;
        assert!(e.contains("names a template connector"), "{e}");
        let e = script_err("Connector::Derive({ base: \"nope\" })").await;
        assert!(e.contains("base connector not found: nope"), "{e}");
        // a literal inside an if is checked in every branch
        let e = script_err(
            "if request.target.port == 1 then Connector::Static(\"direct\") else Connector::Static(\"gone\")",
        )
        .await;
        assert!(e.contains("gone"), "{e}");
        // and so is one in a helper that is never called
        let e = script_err(
            "let unused(h) = Connector::Derive({ base: \"ghost\", server: h }) in Connector::Deny",
        )
        .await;
        assert!(e.contains("ghost"), "{e}");
    }

    #[tokio::test]
    async fn derive_bases_must_be_derivable() {
        script_ok("Connector::Derive({ base: \"hx\", port: 2 })").await;
        let e = script_err("Connector::Derive({ base: \"lb\" })").await;
        assert!(e.contains("loadbalance connector as base"), "{e}");
        // a plain static connector is a valid base
        script_ok("Connector::Derive({ base: \"plain_socks\", port: 9 })").await;
        if cfg!(feature = "ssh") {
            script_ok("Connector::Derive({ base: \"tpl_ssh\", username: \"x\", password: \"y\", fingerprint: \"f\" })").await;
        }
    }

    #[tokio::test]
    async fn derive_keys_must_fit_the_base() {
        let e = script_err("Connector::Derive({ base: \"tpl_socks\", fingerprint: \"x\" })").await;
        assert!(
            e.contains("'fingerprint' does not apply to a socks base"),
            "{e}"
        );
        let e = script_err("Connector::Derive({ base: \"tpl_direct\", server: \"x\" })").await;
        assert!(
            e.contains("'server' does not apply to a direct base"),
            "{e}"
        );
        let e = script_err("Connector::Derive({ base: \"tpl_http\", version: 4 })").await;
        assert!(e.contains("'version' does not apply to a http base"), "{e}");
        if cfg!(feature = "ssh") {
            let e = script_err("Connector::Derive({ base: \"tpl_ssh\", auth: { username: \"a\", password: \"b\" } })").await;
            assert!(e.contains("'auth' does not apply to a ssh base"), "{e}");
        }
        // every possible base of one site is checked
        let e = script_err(
            "Connector::Derive({ base: if request.target.port == 1 then \"tpl_socks\" else \"tpl_direct\", port: 1 })",
        )
        .await;
        assert!(e.contains("'port' does not apply to a direct base"), "{e}");
        // in a helper that is never called, too
        let e = script_err(
            "let unused(h) = Connector::Derive({ base: \"tpl_direct\", server: h }) in Connector::Deny",
        )
        .await;
        assert!(e.contains("'server' does not apply"), "{e}");
    }

    #[tokio::test]
    async fn derive_rejects_spread() {
        let e =
            script_err("let o = { port: 1 } in Connector::Derive({ base: \"tpl_socks\", ..o })")
                .await;
        assert!(
            e.to_lowercase().contains("spread") || e.contains("`..`"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn disabled_dynamic_connectors_only_allow_deny_and_static() {
        let off = DynamicConnectorsConfig {
            enabled: false,
            ..Default::default()
        };
        let yaml = "- targetScript: |\n    Connector::Derive({ base: \"tpl_socks\", port: 2 })\n";
        let e = prepare(yaml, &connectors(), &off).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("dynamicConnectors.enabled is false"),
            "{e:#}"
        );
        prepare(
            "- targetScript: |\n    if request.target.port == 1 then Connector::Deny else Connector::Static(\"direct\")\n",
            &connectors(),
            &off,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn bindings_snapshot_the_referenced_connectors() {
        let out = script_ok(
            "if request.target.port == 1 then Connector::Static(\"direct\") else Connector::Derive({ base: \"tpl_socks\", port: 5 })",
        )
        .await;
        let b = &out[0].script().unwrap().bindings;
        assert_eq!(b.static_connectors.len(), 1);
        assert!(b.static_connectors.contains_key("direct"));
        assert_eq!(b.templates.len(), 1);
        assert_eq!(
            b.templates["tpl_socks"].kind,
            Some(BaseConnectorKind::Socks)
        );
        assert!(b.templates["tpl_socks"].is_template);
    }

    // ---- evaluation ----

    use crate::context::{ContextManager, TargetAddress};

    async fn manager(rules_yaml: &str) -> RulesManager {
        let (reg, entries) = inventory(&connectors());
        let rules = RulesManager::prepare_rules(
            rules(rules_yaml),
            &reg,
            &entries,
            &profiles(),
            &DynamicConnectorsConfig::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
        let m = RulesManager::new();
        m.commit_rules(rules).await;
        m
    }

    fn script_rule(name: Option<&str>, filter: Option<&str>, script: &str) -> String {
        let mut out = String::new();
        if let Some(n) = name {
            out += &format!("- name: {n}\n  ");
        } else {
            out += "- ";
        }
        if let Some(f) = filter {
            out += &format!("filter: '{f}'\n  ");
        }
        out += &format!("targetScript: |\n    {}\n", script.replace('\n', "\n    "));
        out
    }

    async fn request(user: Option<&str>, port: u16) -> crate::context::ContextRef {
        let mgr = Arc::new(ContextManager::default());
        let ctx = mgr
            .create_context("l".to_string(), ([127, 0, 0, 1], 5000).into())
            .await;
        {
            let mut g = ctx.write().await;
            g.set_target(TargetAddress::DomainPort("example.com".to_string(), port));
            if let Some(u) = user {
                g.set_extra("user", u);
            }
        }
        // keep the manager alive for the test's duration
        std::mem::forget(mgr);
        ctx
    }

    fn dynamic(d: RuleDecision) -> (DynamicConnectorSpec, String, String) {
        match d {
            RuleDecision::Dynamic {
                spec,
                metric_label,
                detail,
                ..
            } => (spec, metric_label, detail),
            other => panic!("expected a dynamic decision, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn static_rules_decide_with_the_connector_name() {
        let m = manager("- name: s\n  target: direct\n").await;
        match m.eval_rules(&request(None, 1).await).await.unwrap() {
            RuleDecision::Static {
                connector,
                metric_label,
            } => {
                assert_eq!(connector.name(), "direct");
                assert_eq!(metric_label, "direct");
            }
            other => panic!("{other:?}"),
        }
        let m = manager("- target: deny\n").await;
        assert!(matches!(
            m.eval_rules(&request(None, 1).await).await.unwrap(),
            RuleDecision::Deny
        ));
        // no rule matches
        let m = manager("- filter: 'request.target.port == 2'\n  target: direct\n").await;
        assert!(matches!(
            m.eval_rules(&request(None, 1).await).await.unwrap(),
            RuleDecision::Deny
        ));
    }

    #[tokio::test]
    async fn script_decides_deny_static_and_derive() {
        let m = manager(&script_rule(
            Some("router"),
            None,
            r#"match extra(request, "user") with
| Some(u) -> if u == "static" then Connector::Static("plain_socks")
             else if u == "alice" then Connector::Derive({
               base: "tpl_socks", server: `egress-${u}.internal`, port: 1080,
               auth: { username: u, password: "pw" } })
             else Connector::Deny
| None -> Connector::Deny
end"#,
        ))
        .await;
        assert!(matches!(
            m.eval_rules(&request(None, 1).await).await.unwrap(),
            RuleDecision::Deny
        ));
        assert!(matches!(
            m.eval_rules(&request(Some("zed"), 1).await).await.unwrap(),
            RuleDecision::Deny
        ));
        match m
            .eval_rules(&request(Some("static"), 1).await)
            .await
            .unwrap()
        {
            RuleDecision::Static {
                connector,
                metric_label,
            } => {
                assert_eq!(connector.name(), "plain_socks");
                assert_eq!(metric_label, "plain_socks");
            }
            other => panic!("{other:?}"),
        }
        let (spec, label, detail) = dynamic(
            m.eval_rules(&request(Some("alice"), 1).await)
                .await
                .unwrap(),
        );
        assert_eq!(spec.base.as_deref(), Some("tpl_socks"));
        assert_eq!(label, "router");
        assert_eq!(detail, "socks://egress-alice.internal:1080");
        assert!(spec.merged["name"].as_str().unwrap().starts_with("dyn#"));
        assert_eq!(spec.merged["type"].as_str(), Some("socks"));
        assert_eq!(spec.merged["auth"]["password"].as_str(), Some("pw"));
        assert!(spec.merged.get("template").is_none());
        // every decision gets its own internal name
        let (spec2, _, _) = dynamic(
            m.eval_rules(&request(Some("alice"), 1).await)
                .await
                .unwrap(),
        );
        assert_ne!(spec.merged["name"], spec2.merged["name"]);
    }

    #[tokio::test]
    async fn metric_label_priority_is_tag_then_rule_name_then_base() {
        let derive = |tag: &str| {
            format!("Connector::Derive({{ base: \"tpl_direct\", bind: \"127.0.0.1\"{tag} }})")
        };
        let m = manager(&format!(
            "{}{}{}",
            script_rule(
                Some("named_tagged"),
                Some("request.target.port == 1"),
                &derive(", tag: \"my_tag\"")
            ),
            script_rule(Some("named"), Some("request.target.port == 2"), &derive("")),
            script_rule(None, Some("request.target.port == 3"), &derive("")),
        ))
        .await;
        let (_, label, detail) = dynamic(m.eval_rules(&request(None, 1).await).await.unwrap());
        assert_eq!(label, "my_tag");
        // the high-cardinality detail is separate from the label
        assert_eq!(detail, "direct(bind=127.0.0.1)");
        let (_, label, _) = dynamic(m.eval_rules(&request(None, 2).await).await.unwrap());
        assert_eq!(label, "named");
        let (_, label, _) = dynamic(m.eval_rules(&request(None, 3).await).await.unwrap());
        assert_eq!(label, "dynamic:derive:tpl_direct");
    }

    #[tokio::test]
    async fn derive_details_for_each_base() {
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Derive({ base: "tpl_http", server: "10.0.0.5", port: 8080, forceConnect: true })
| 2 -> Connector::Derive({ base: "plain_socks", server: "10.0.0.6", port: 2222 })
| 3 -> Connector::Derive({ base: "plain_socks", port: 9 })
| _ -> Connector::Derive({ base: "tpl_direct", fwmark: 7 })
end"#,
        ))
        .await;
        let det = |port| {
            let m = &m;
            async move { dynamic(m.eval_rules(&request(None, port).await).await.unwrap()).2 }
        };
        assert_eq!(det(1).await, "http://10.0.0.5:8080");
        assert_eq!(det(2).await, "socks://10.0.0.6:2222");
        #[cfg(feature = "ssh")]
        {
            let m = manager(&script_rule(
                None,
                None,
                r#"Connector::Derive({ base: "tpl_ssh", server: "10.0.0.6", port: 2222, username: "bob", password: "x" })"#,
            ))
            .await;
            let (_, _, detail) = dynamic(m.eval_rules(&request(None, 1).await).await.unwrap());
            assert_eq!(detail, "ssh://bob@10.0.0.6:2222");
        }
        assert_eq!(det(3).await, "socks://127.0.0.1:9");
        assert_eq!(det(4).await, "direct(fwmark=7)");
    }

    #[tokio::test]
    async fn script_errors_fail_closed_and_are_counted() {
        let m = manager(&format!(
            "{}{}",
            script_rule(
                Some("boom"),
                Some("request.target.port == 1"),
                "Connector::Derive({ base: \"tpl_socks\", port: 1 / (request.target.port - 1) })",
            ),
            "- name: fallback\n  target: direct\n",
        ))
        .await;
        // the matching rule fails: the error is returned, not the next rule
        let e = m.eval_rules(&request(None, 1).await).await.unwrap_err();
        assert!(format!("{e:#}").contains("division by zero"), "{e:#}");
        {
            let rules = m.rules().await;
            assert_eq!(rules[0].error_count(), 1);
            assert_eq!(rules[1].error_count(), 0);
        }
        // other requests still reach the fallback
        assert!(matches!(
            m.eval_rules(&request(None, 2).await).await.unwrap(),
            RuleDecision::Static { .. }
        ));
        let _ = m.eval_rules(&request(None, 1).await).await.unwrap_err();
        assert_eq!(m.rules().await[0].error_count(), 2);
    }

    #[tokio::test]
    async fn env_function_reads_the_environment() {
        // SAFETY: a variable only this test uses
        unsafe { std::env::set_var("REDPROXY_TEST_UPSTREAM_PASS", "s3cret") };
        let m = manager(&script_rule(
            None,
            None,
            r#"Connector::Derive({ base: "tpl_http", auth: { username: "u",
  password: match env("REDPROXY_TEST_UPSTREAM_PASS") with | Some(p) -> p | None -> "none" end } })"#,
        ))
        .await;
        let (spec, _, _) = dynamic(m.eval_rules(&request(None, 1).await).await.unwrap());
        assert_eq!(spec.merged["auth"]["password"].as_str(), Some("s3cret"));
    }

    // ---- direct construction of every connector type ----

    use crate::connectors::dynamic::SharedDynamicResources;
    use crate::connectors::dynamic_pool::DynamicConnectorPool;
    use crate::context::Feature;

    /// The decision of a one-rule script for a request to `port`.
    async fn decision_of(script: &str, port: u16) -> RuleDecision {
        let m = manager(&script_rule(None, None, script)).await;
        m.eval_rules(&request(None, port).await).await.unwrap()
    }

    #[tokio::test]
    async fn direct_variants_decide_with_details_labels_and_kinds() {
        let (spec, label, detail) = dynamic(
            decision_of(
                r#"Connector::Direct({ bind: "127.0.0.1", fwmark: 5, keepalive: false })"#,
                1,
            )
            .await,
        );
        assert_eq!(detail, "direct(bind=127.0.0.1,fwmark=5)");
        assert_eq!(label, "dynamic:direct");
        assert_eq!(spec.kind, BaseConnectorKind::Direct);
        assert!(spec.base.is_none() && !spec.is_pooled());
        assert_eq!(spec.merged["type"].as_str(), Some("direct"));
        assert_eq!(spec.merged["keepalive"].as_bool(), Some(false));
        assert!(spec.merged["name"].as_str().unwrap().starts_with("dyn#"));

        let (spec, label, detail) = dynamic(
            decision_of(
                r#"Connector::Socks({ server: "10.0.0.7", port: 1080, version: 4,
                    auth: { username: "u", password: "p" }, tlsProfile: "corp" })"#,
                1,
            )
            .await,
        );
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("dynamic:socks", "socks://10.0.0.7:1080")
        );
        assert_eq!(spec.tls_profile.as_deref(), Some("corp"));
        assert_eq!(spec.merged["version"].as_i64(), Some(4));
        assert_eq!(spec.merged["auth"]["username"].as_str(), Some("u"));
        assert!(spec.merged.get("tlsProfile").is_none() && spec.merged.get("tls").is_none());
        assert!(!spec.is_pooled());

        let (spec, label, detail) = dynamic(
            decision_of(
                r#"Connector::Http({ server: "10.0.0.8", port: 8080, forceConnect: true })"#,
                1,
            )
            .await,
        );
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("dynamic:http", "http://10.0.0.8:8080")
        );
        assert_eq!(spec.merged["forceConnect"].as_bool(), Some(true));
        assert!(!spec.is_pooled());
    }

    #[cfg(feature = "h3")]
    #[tokio::test]
    async fn httpx_h3_decisions_carry_the_h3_protocol() {
        let m = manager(&script_rule(
            None,
            None,
            r#"Connector::Httpx({ server: "h", port: 443, protocol: HttpProtocol::H3({}), tlsProfile: "corp" })"#,
        ))
        .await;
        let (spec, _, detail) = dynamic(m.eval_rules(&request(None, 1).await).await.unwrap());
        assert_eq!(detail, "httpx+h3://h:443");
        assert_eq!(spec.merged["protocol"]["type"].as_str(), Some("h3"));
    }

    #[cfg(not(feature = "h3"))]
    #[tokio::test]
    async fn h3_is_rejected_at_load_time_without_the_h3_feature() {
        let e = prepare(
            &script_rule(
                None,
                None,
                r#"Connector::Httpx({ server: "h", port: 443, protocol: HttpProtocol::H3({}) })"#,
            ),
            CONNECTORS_BASE,
            &DynamicConnectorsConfig::default(),
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(format!("{e:#}").contains("H3"), "{e:#}");
    }

    #[tokio::test]
    async fn httpx_decisions_carry_protocol_defaults_and_pooling() {
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Httpx({ server: "h", port: 443 })
| 2 -> Connector::Httpx({ server: "h", port: 443, protocol: HttpProtocol::Http1({ keepAlive: false }) })
| 3 -> Connector::Httpx({ server: "h", port: 443, protocol: HttpProtocol::H2({ maxConcurrentStreams: 10 }),
         enableForwardProxy: false, interceptWebsocketUpgrades: true, connectTimeoutSecs: 3,
         auth: { username: "a", password: "b" }, tlsProfile: "corp", tag: "edge" })
| _ -> Connector::Httpx({ server: "h", port: 443, protocol: HttpProtocol::Http1({}) })
end"#,
        ))
        .await;
        let d = |port| {
            let m = &m;
            async move { dynamic(m.eval_rules(&request(None, port).await).await.unwrap()) }
        };
        let (spec, label, detail) = d(1).await;
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("dynamic:httpx", "httpx+h1://h:443")
        );
        assert_eq!(spec.merged["protocol"]["type"].as_str(), Some("http/1.1"));
        assert_eq!(spec.merged["protocol"]["keep_alive"].as_bool(), Some(true));
        assert!(spec.is_pooled());
        let (spec, ..) = d(2).await;
        assert_eq!(spec.merged["protocol"]["keep_alive"].as_bool(), Some(false));
        let (spec, label, detail) = d(3).await;
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("edge", "httpx+h2://h:443")
        );
        assert_eq!(spec.merged["protocol"]["type"].as_str(), Some("h2"));
        assert_eq!(
            spec.merged["protocol"]["max_concurrent_streams"].as_i64(),
            Some(10)
        );
        assert_eq!(
            spec.merged["intercept_websocket_upgrades"].as_bool(),
            Some(true)
        );
        assert_eq!(spec.merged["enable_forward_proxy"].as_bool(), Some(false));
        assert_eq!(spec.merged["connect_timeout_secs"].as_i64(), Some(3));
        assert_eq!(spec.merged["auth"]["password"].as_str(), Some("b"));
        let (spec, ..) = d(5).await;
        assert_eq!(spec.merged["protocol"]["type"].as_str(), Some("http/1.1"));
        assert!(spec.merged["protocol"].get("keep_alive").is_none());
    }

    #[cfg(feature = "h3")]
    #[tokio::test]
    async fn h3_dynamic_connector_with_tls_profile_builds_and_initializes() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Httpx({ server: "127.0.0.1", port: 443, protocol: HttpProtocol::H3({}), tlsProfile: "corp" })
| _ -> Connector::Httpx({ server: "127.0.0.1", port: 443, protocol: HttpProtocol::H3({}) })
end"#,
        ))
        .await;
        // With tlsProfile: TLS is injected before HttpxConnector::validate(), so build + init succeed.
        let (spec, bindings) = spec_of(&m, 1).await;
        let conn = spec.resolve(&bindings, &shared, &pool).await.unwrap();
        conn.shutdown().await.unwrap();
        // Without tlsProfile: validation still rejects HTTP/3 without TLS.
        let (spec, bindings) = spec_of(&m, 2).await;
        let err = spec.resolve(&bindings, &shared, &pool).await.err().unwrap();
        assert!(
            format!("{err:#}").contains("requires TLS"),
            "unexpected error: {err:#}"
        );
    }

    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn quic_decisions_force_the_bind_address() {
        let (spec, label, detail) = dynamic(
            decision_of(
                r#"Connector::Quic({ server: "q.example", port: 443, tlsProfile: "corp", bbr: false, inlineUdp: true })"#,
                1,
            )
            .await,
        );
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("dynamic:quic", "quic://q.example:443")
        );
        assert_eq!(spec.merged["bind"].as_str(), Some("[::]:0"));
        assert_eq!(spec.merged["bbr"].as_bool(), Some(false));
        assert_eq!(spec.merged["inlineUdp"].as_bool(), Some(true));
        assert_eq!(spec.tls_profile.as_deref(), Some("corp"));
        assert!(spec.is_pooled());
        // `tlsProfile` is required
        let e = script_err(r#"Connector::Quic({ server: "q", port: 1 })"#).await;
        assert!(e.contains("tlsProfile"), "{e}");
    }

    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn ssh_decisions_require_a_password() {
        let (spec, label, detail) = dynamic(
            decision_of(
                r#"Connector::Ssh({ server: "s.example", username: "bob", password: "pw",
                   fingerprint: "SHA256:abc", inactivityTimeoutSecs: 5 })"#,
                1,
            )
            .await,
        );
        assert_eq!(
            (label.as_str(), detail.as_str()),
            ("dynamic:ssh", "ssh://bob@s.example:22")
        );
        assert_eq!(spec.merged["port"].as_i64(), Some(22), "the default port");
        assert_eq!(spec.merged["auth"]["type"].as_str(), Some("password"));
        assert_eq!(
            spec.merged["serverKeyVerification"]["fingerprint"].as_str(),
            Some("SHA256:abc")
        );
        assert_eq!(spec.merged["inactivityTimeoutSecs"].as_i64(), Some(5));
        assert!(!spec.is_pooled());
        // without a fingerprint the connector's default (accept any) stays
        let (spec, ..) = dynamic(
            decision_of(
                r#"Connector::Ssh({ server: "s", port: 2222, username: "u", password: "p" })"#,
                1,
            )
            .await,
        );
        assert!(spec.merged.get("serverKeyVerification").is_none());
        // a missing password does not compile
        let e = script_err(r#"Connector::Ssh({ server: "s", username: "u" })"#).await;
        assert!(e.contains("password"), "{e}");
    }

    #[cfg(not(feature = "quic"))]
    #[tokio::test]
    async fn quic_needs_its_feature() {
        let e =
            script_err(r#"Connector::Quic({ server: "q", port: 1, tlsProfile: "corp" })"#).await;
        assert!(e.contains("'quic' feature"), "{e}");
    }

    #[cfg(not(feature = "ssh"))]
    #[tokio::test]
    async fn ssh_needs_its_feature() {
        let e =
            script_err(r#"Connector::Ssh({ server: "s", username: "u", password: "p" })"#).await;
        assert!(e.contains("'ssh' feature"), "{e}");
    }

    #[tokio::test]
    async fn labels_prefer_tag_then_rule_name_then_kind_for_every_variant() {
        let m = manager(&format!(
            "{}{}{}",
            script_rule(
                Some("tagged"),
                Some("request.target.port == 1"),
                r#"Connector::Socks({ server: "h", port: 1, tag: "my_tag" })"#
            ),
            script_rule(
                Some("named"),
                Some("request.target.port == 2"),
                r#"Connector::Httpx({ server: "h", port: 1 })"#
            ),
            script_rule(
                None,
                Some("request.target.port == 3"),
                r#"Connector::Http({ server: "h", port: 1 })"#
            ),
        ))
        .await;
        let label = |port| {
            let m = &m;
            async move { dynamic(m.eval_rules(&request(None, port).await).await.unwrap()).1 }
        };
        assert_eq!(label(1).await, "my_tag");
        assert_eq!(label(2).await, "named");
        assert_eq!(label(3).await, "dynamic:http");
    }

    #[tokio::test]
    async fn tls_profiles_are_checked_at_load() {
        script_ok(r#"Connector::Socks({ server: "h", port: 1, tlsProfile: "corp" })"#).await;
        let e =
            script_err(r#"Connector::Socks({ server: "h", port: 1, tlsProfile: "nope" })"#).await;
        assert!(e.contains("tlsProfile not found: nope"), "{e}");
        let e =
            script_err(r#"Connector::Http({ server: "h", port: 1, tlsProfile: "nope" })"#).await;
        assert!(
            e.contains("Connector::Http: tlsProfile not found: nope"),
            "{e}"
        );
        let e =
            script_err(r#"Connector::Httpx({ server: "h", port: 1, tlsProfile: "nope" })"#).await;
        assert!(
            e.contains("Connector::Httpx: tlsProfile not found: nope"),
            "{e}"
        );
        // in every branch
        let e = script_err(
            r#"Connector::Socks({ server: "h", port: 1, tlsProfile: if request.target.port == 1 then "corp" else "gone" })"#,
        )
        .await;
        assert!(e.contains("gone"), "{e}");
        // and it has to be a literal
        let e = script_err(
            r#"let p = request.listener in Connector::Socks({ server: "h", port: 1, tlsProfile: p })"#,
        )
        .await;
        assert!(e.contains("string literal"), "{e}");
        let out = script_ok(
            r#"if request.target.port == 1 then Connector::Socks({ server: "h", port: 1, tlsProfile: "corp" })
               else Connector::Httpx({ server: "h", port: 1, tlsProfile: "other" })"#,
        )
        .await;
        let b = &out[0].script().unwrap().bindings;
        let mut names: Vec<_> = b.tls_profiles.keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["corp", "other"]);
    }

    #[tokio::test]
    async fn disabled_dynamic_connectors_reject_every_building_variant() {
        let off = DynamicConnectorsConfig {
            enabled: false,
            ..Default::default()
        };
        let mut scripts = vec![
            r#"Connector::Direct({})"#.to_owned(),
            r#"Connector::Socks({ server: "h", port: 1 })"#.to_owned(),
            r#"Connector::Http({ server: "h", port: 1 })"#.to_owned(),
            r#"Connector::Httpx({ server: "h", port: 1 })"#.to_owned(),
        ];
        if cfg!(feature = "quic") {
            scripts.push(r#"Connector::Quic({ server: "h", port: 1, tlsProfile: "corp" })"#.into());
        }
        if cfg!(feature = "ssh") {
            scripts.push(r#"Connector::Ssh({ server: "h", username: "u", password: "p" })"#.into());
        }
        for script in scripts {
            let yaml = format!("- targetScript: |\n    {script}\n");
            let e = prepare(&yaml, &connectors(), &off).await.unwrap_err();
            assert!(
                format!("{e:#}").contains("dynamicConnectors.enabled is false"),
                "{script}: {e:#}"
            );
        }
    }

    #[tokio::test]
    async fn derive_from_httpx_and_quic_bases() {
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Derive({ base: "tpl_hx", server: "edge.example", port: 8443,
         auth: { username: "u", password: "p" } })
| 2 -> Connector::Derive({ base: "tpl_hx2", server: "edge.example", port: 9443 })
| _ -> Connector::Derive({ base: "hx", tag: "static_hx" })
end"#,
        ))
        .await;
        let d = |port| {
            let m = &m;
            async move { dynamic(m.eval_rules(&request(None, port).await).await.unwrap()) }
        };
        let (spec, label, detail) = d(1).await;
        assert_eq!(label, "dynamic:derive:tpl_hx");
        assert_eq!(detail, "httpx+h1://edge.example:8443");
        assert_eq!(spec.kind, BaseConnectorKind::Httpx);
        assert_eq!(spec.base.as_deref(), Some("tpl_hx"));
        assert!(spec.is_pooled());
        assert_eq!(spec.merged["auth"]["username"].as_str(), Some("u"));
        let (_, _, detail) = d(2).await;
        assert_eq!(detail, "httpx+h2://edge.example:9443");
        let (_, label, detail) = d(3).await;
        assert_eq!(label, "static_hx");
        assert_eq!(detail, "httpx+h1://127.0.0.1:1");

        // keys that do not apply
        let e = script_err(r#"Connector::Derive({ base: "tpl_hx", forceConnect: true })"#).await;
        assert!(
            e.contains("'forceConnect' does not apply to a httpx base"),
            "{e}"
        );
        #[cfg(feature = "quic")]
        {
            let m = manager(&script_rule(
                None,
                None,
                r#"Connector::Derive({ base: "tpl_quic", server: "q.example", port: 4433 })"#,
            ))
            .await;
            let (spec, label, detail) =
                dynamic(m.eval_rules(&request(None, 1).await).await.unwrap());
            assert_eq!(label, "dynamic:derive:tpl_quic");
            assert_eq!(detail, "quic://q.example:4433");
            assert_eq!(spec.kind, BaseConnectorKind::Quic);
            // the base's fixed port is not inherited
            assert_eq!(spec.merged["bind"].as_str(), Some("[::]:0"));
            let e = script_err(r#"Connector::Derive({ base: "tpl_quic", auth: { username: "a", password: "b" } })"#).await;
            assert!(e.contains("'auth' does not apply to a quic base"), "{e}");
        }
    }

    // ---- building and pooling ----

    fn shared() -> Arc<SharedDynamicResources> {
        Arc::new(SharedDynamicResources::new())
    }

    #[tokio::test]
    async fn lightweight_variants_build_per_request_and_skip_the_pool() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Direct({ bind: "127.0.0.1" })
| 2 -> Connector::Socks({ server: "127.0.0.1", port: 1, version: 4 })
| 3 -> Connector::Socks({ server: "127.0.0.1", port: 1, tlsProfile: "corp" })
| 4 -> Connector::Http({ server: "127.0.0.1", port: 1, tlsProfile: "corp" })
| _ -> Connector::Derive({ base: "tpl_socks", port: 9 })
end"#,
        ))
        .await;
        let mut seen: Vec<Arc<dyn Connector>> = Vec::new();
        for port in 1..=5 {
            let (spec, bindings) = match m.eval_rules(&request(None, port).await).await.unwrap() {
                RuleDecision::Dynamic { spec, bindings, .. } => (spec, bindings),
                other => panic!("{other:?}"),
            };
            assert!(spec.pool_key(&bindings).unwrap().is_none());
            let c = spec.resolve(&bindings, &shared, &pool).await.unwrap();
            // a fresh connector every time
            let again = spec.resolve(&bindings, &shared, &pool).await.unwrap();
            assert!(!Arc::ptr_eq(&c, &again));
            seen.push(c);
        }
        assert!(pool.is_empty(), "nothing lightweight is pooled");
        assert!(seen[0].has_feature(Feature::UdpBind) && seen[0].has_feature(Feature::TcpBind));
        assert!(
            !seen[1].has_feature(Feature::UdpForward),
            "socks4 has no UDP"
        );
        assert!(seen[2].has_feature(Feature::UdpForward));
        assert!(seen[3].has_feature(Feature::UdpForward));
        // each connector has its own internal name
        let mut names: Vec<_> = seen.iter().map(|c| c.name().to_owned()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 5);
        assert!(names.iter().all(|n| n.starts_with("dyn#")));
    }

    #[tokio::test]
    async fn direct_connectors_share_resolver_and_udp_ports() {
        let shared = SharedDynamicResources::new();
        let a = shared.default_dns().unwrap();
        let b = shared.dns_for("system").unwrap();
        assert!(a.shares_resolver_with(&b), "one resolver for all");
        let c = shared.dns_for("8.8.8.8").unwrap();
        assert!(!a.shares_resolver_with(&c), "another `servers` setting");
        assert!(Arc::ptr_eq(
            &shared.udp_binds_for(None),
            &shared.udp_binds_for(None)
        ));
        assert!(!Arc::ptr_eq(
            &shared.udp_binds_for(None),
            &shared.udp_binds_for(Some("127.0.0.1".parse().unwrap()))
        ));
    }

    /// The decision of `script` for a request to `port` with its spec and bindings.
    async fn spec_of(m: &RulesManager, port: u16) -> (DynamicConnectorSpec, Arc<RuleBindings>) {
        match m.eval_rules(&request(None, port).await).await.unwrap() {
            RuleDecision::Dynamic { spec, bindings, .. } => (spec, bindings),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn httpx_connectors_are_pooled_by_their_canonical_spec() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"match request.target.port with
| 1 -> Connector::Httpx({ server: "127.0.0.1", port: 1 })
| 2 -> Connector::Httpx({ server: "127.0.0.1", port: 1,
         protocol: HttpProtocol::Http1({ keepAlive: true }), enableForwardProxy: false })
| 3 -> Connector::Httpx({ server: "127.0.0.1", port: 1,
         protocol: HttpProtocol::Http1({ keepAlive: false }) })
| 4 -> Connector::Httpx({ server: "127.0.0.1", port: 2 })
| 5 -> Connector::Httpx({ server: "127.0.0.1", port: 1, tlsProfile: "corp" })
| 6 -> Connector::Httpx({ server: "127.0.0.1", port: 1, tlsProfile: "other" })
| 7 -> Connector::Httpx({ server: "127.0.0.1", port: 1, protocol: HttpProtocol::H2({}), tlsProfile: "corp" })
| _ -> Connector::Derive({ base: "tpl_hx", port: 1 })
end"#,
        ))
        .await;
        let mut keys = Vec::new();
        let mut conns = Vec::new();
        for port in 1..=8 {
            let (spec, bindings) = spec_of(&m, port).await;
            keys.push(spec.pool_key(&bindings).unwrap().expect("pooled"));
            conns.push(spec.resolve(&bindings, &shared, &pool).await.unwrap());
        }
        // 1 and 2 spell the same defaults differently: one entry
        assert_eq!(keys[0], keys[1]);
        assert!(Arc::ptr_eq(&conns[0], &conns[1]));
        // everything else differs: keep-alive, port, profile, profile name, ALPN
        for i in 2..8 {
            for j in 0..i {
                assert_ne!(keys[i], keys[j], "{i} vs {j}");
            }
        }
        assert_eq!(pool.len(), 7);
        // the same again hits
        let (spec, bindings) = spec_of(&m, 1).await;
        let again = spec.resolve(&bindings, &shared, &pool).await.unwrap();
        assert!(Arc::ptr_eq(&again, &conns[0]));
        assert_eq!(pool.len(), 7);
        // a derive carries the base's instance id
        assert!(keys[7].base_instance_id.is_some());
        assert_eq!(keys[7].base.as_deref(), Some("tpl_hx"));
        assert!(keys[4].tls_profile_instance_id.is_some());
        assert!(keys[0].tls_profile_instance_id.is_none() && keys[0].base_instance_id.is_none());
        assert_eq!(
            keys[0].protocol,
            Some(crate::connectors::dynamic_pool::CanonicalProtocol::Http1 { keep_alive: true })
        );
        assert!(!keys[0].enable_forward_proxy && !keys[0].bbr && !keys[0].inline_udp);
    }

    #[tokio::test]
    async fn rebuilt_templates_and_profiles_get_new_pool_keys() {
        install_crypto();
        let m = manager(&script_rule(
            None,
            None,
            r#"if request.target.port == 1 then Connector::Derive({ base: "tpl_hx", port: 1 })
               else Connector::Httpx({ server: "h", port: 1, tlsProfile: "corp" })"#,
        ))
        .await;
        let (spec, bindings) = spec_of(&m, 1).await;
        let key = spec.pool_key(&bindings).unwrap().unwrap();
        // the template is rebuilt (changed, or reloaded with force_refresh)
        let mut rebuilt = RuleBindings::default();
        for (n, e) in &bindings.templates {
            let mut e2 = (**e).clone();
            e2.instance_id += 1000;
            rebuilt.templates.insert(n.clone(), Arc::new(e2));
        }
        let new_key = spec.pool_key(&rebuilt).unwrap().unwrap();
        assert_ne!(key, new_key);
        assert_eq!(
            key.base_instance_id.unwrap() + 1000,
            new_key.base_instance_id.unwrap()
        );

        let (spec, bindings) = spec_of(&m, 2).await;
        let key = spec.pool_key(&bindings).unwrap().unwrap();
        let fresh = crate::connectors::dynamic::TlsProfileEntry::new(
            "corp",
            serde_yaml_ng::from_str("insecure: true\n").unwrap(),
        )
        .unwrap();
        let mut reloaded = RuleBindings::default();
        reloaded.tls_profiles.insert("corp".into(), Arc::new(fresh));
        let new_key = spec.pool_key(&reloaded).unwrap().unwrap();
        assert_ne!(key, new_key);
        assert_eq!(key.tls_profile, new_key.tls_profile);
    }

    #[tokio::test]
    async fn pooled_connectors_are_initialized_once_for_concurrent_requests() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"Connector::Httpx({ server: "127.0.0.1", port: 1, protocol: HttpProtocol::H2({}), tlsProfile: "corp" })"#,
        ))
        .await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (spec, bindings) = spec_of(&m, 1).await;
            let (pool, shared) = (pool.clone(), shared.clone());
            tasks.push(tokio::spawn(async move {
                spec.resolve(&bindings, &shared, &pool).await
            }));
        }
        let mut got = Vec::new();
        for t in tasks {
            got.push(t.await.unwrap().unwrap());
        }
        assert!(got.iter().all(|c| Arc::ptr_eq(c, &got[0])));
        assert_eq!(pool.len(), 1);
    }

    #[tokio::test]
    async fn a_failing_pooled_build_is_reported_and_not_cached() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        // h2 with forward proxying is rejected by the connector
        let m = manager(&script_rule(
            None,
            None,
            r#"Connector::Httpx({ server: "h", port: 1, protocol: HttpProtocol::H2({ maxConcurrentStreams: 0 }) })"#,
        ))
        .await;
        let (spec, bindings) = spec_of(&m, 1).await;
        let e = spec
            .resolve(&bindings, &shared, &pool)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(format!("{e:#}").contains("max_concurrent_streams"), "{e:#}");
        assert!(pool.is_empty());
    }

    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn quic_connectors_get_their_own_endpoint_and_are_pooled() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"if request.target.port == 1
   then Connector::Quic({ server: "127.0.0.1", port: 4433, tlsProfile: "corp" })
   else Connector::Derive({ base: "tpl_quic", port: 4433 })"#,
        ))
        .await;
        let (spec, bindings) = spec_of(&m, 1).await;
        let a = spec.resolve(&bindings, &shared, &pool).await.unwrap();
        let b = spec.resolve(&bindings, &shared, &pool).await.unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.has_feature(Feature::UdpForward));
        let key = spec.pool_key(&bindings).unwrap().unwrap();
        assert!(
            key.bbr && !key.inline_udp,
            "defaults are explicit in the key"
        );
        // derived from a template whose own bind is a fixed port: still builds
        let (spec, bindings) = spec_of(&m, 2).await;
        let c = spec.resolve(&bindings, &shared, &pool).await.unwrap();
        assert!(!Arc::ptr_eq(&a, &c));
        assert_eq!(pool.len(), 2);
        pool.shutdown_all().await;
        assert!(pool.is_empty());
    }

    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn ssh_connectors_are_built_per_request() {
        install_crypto();
        let pool = DynamicConnectorPool::new(DynamicConnectorsConfig::default());
        let shared = shared();
        let m = manager(&script_rule(
            None,
            None,
            r#"if request.target.port == 1
   then Connector::Ssh({ server: "127.0.0.1", username: "u", password: "p" })
   else Connector::Derive({ base: "tpl_ssh", server: "127.0.0.2", username: "v", password: "q" })"#,
        ))
        .await;
        for port in [1, 2] {
            let (spec, bindings) = spec_of(&m, port).await;
            assert!(spec.pool_key(&bindings).unwrap().is_none());
            let c = spec.resolve(&bindings, &shared, &pool).await.unwrap();
            assert!(c.has_feature(Feature::TcpForward));
            assert!(!c.has_feature(Feature::UdpForward));
        }
        assert!(pool.is_empty());
    }
}

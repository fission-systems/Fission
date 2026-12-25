//! `debug --provider`: a third-party `debug/1` provider (ADR 0041, RFC 0001).
//! The provider runs for one invocation.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use fission_dynamic::debug::provider::{ProviderChannel, ProviderExecutionBackend};
use fission_plugin_protocol::{NamespaceInfo, NamespaceRef, Notification};
use fission_provider::{
    CallError, LaunchOptions, Manifest, Provenance, ProviderError, Session, Timeouts,
};
use serde_json::{Value, json};

/// The most bytes one provider session may send.
const MAX_TOTAL_BYTES: u64 = 256 << 20;

/// The provider of one invocation.
pub(super) struct ProviderChoice {
    /// An id in the providers directory, or a manifest path.
    pub selector: String,
    /// What to attach to; the provider defines its members.
    pub target: Option<Value>,
}

impl ProviderChoice {
    /// Check `--provider-target` before anything is started.
    pub(super) fn new(selector: String, target: Option<&str>) -> Result<Self> {
        let target = target
            .map(|text| {
                let target: Value =
                    serde_json::from_str(text).context("`--provider-target` is not valid JSON")?;
                anyhow::ensure!(
                    target.get("kind").and_then(Value::as_str).is_some(),
                    "`--provider-target` must be a JSON object with a string `kind`"
                );
                Ok(target)
            })
            .transpose()?;
        Ok(Self { selector, target })
    }
}

/// What the report says about the provider. It is read when the report is
/// written: the count of dropped notifications grows during the session.
#[derive(Clone)]
pub(super) struct ProviderRecord(Arc<Mutex<Provenance>>);

impl ProviderRecord {
    /// `data.provenance` of RFC 0001 section 8.
    pub(super) fn provenance(&self) -> Value {
        let provenance = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        json!({ "providers": [&*provenance] })
    }
}

/// The session, keeping the record current after every exchange.
struct Recorded {
    session: Session,
    record: ProviderRecord,
}

impl Recorded {
    fn update(&self) {
        let mut record = self.record.0.lock().unwrap_or_else(PoisonError::into_inner);
        *record = self.session.provenance();
    }
}

impl ProviderChannel for Recorded {
    fn provider_id(&self) -> &str {
        self.session.id()
    }

    fn namespace(&self) -> Option<&NamespaceInfo> {
        ProviderChannel::namespace(&self.session)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError> {
        let result = self.session.call(method, params);
        self.update();
        result
    }

    fn queued_notification(&mut self) -> Option<Notification> {
        self.session.queued_notification()
    }

    fn next_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Notification>, ProviderError> {
        let notification = self.session.next_notification(timeout);
        self.update();
        notification
    }

    fn shutdown(&mut self) -> Result<(), CallError> {
        self.session.shutdown()
    }
}

/// Start the provider `selector` names and open an adapter over it.
pub(super) fn connect(selector: &str) -> Result<(ProviderExecutionBackend, ProviderRecord)> {
    let providers =
        fission_util::dirs::config_dir().map(|dir| dir.join("fission").join("providers"));
    let manifest = Manifest::resolve(selector, providers.as_deref())?;
    let cache = fission_core::resource_roots::fission_cache_dir()
        .context("this host has no user cache directory for providers")?;
    let options = LaunchOptions {
        cache_dir: cache.join("providers"),
        peer_version: env!("CARGO_PKG_VERSION").to_string(),
        wants: vec![NamespaceRef {
            namespace: "debug".to_string(),
            versions: vec![1],
        }],
        timeouts: Timeouts::default(),
        max_total_bytes: MAX_TOTAL_BYTES,
    };
    let session = Session::start(&manifest, &options)?;
    let record = ProviderRecord(Arc::new(Mutex::new(session.provenance())));
    let channel = Recorded {
        session,
        record: record.clone(),
    };
    Ok((ProviderExecutionBackend::new(Box::new(channel))?, record))
}

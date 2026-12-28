//! Host policy and bounded dispatch for `oap-mcp batch`. Only the host registers tools.

use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task::{JoinError, JoinSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpCall {
    pub server: String,
    pub tool: String,
    pub arguments: Value,
    /// Each selected dot-path becomes a key in the result. Omission returns the whole value.
    pub fields: Option<Vec<String>>,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum Outcome<E> {
    Completed(Value),
    Ask,
    Denied,
    Failed(E),
}

pub trait McpTransport: Send + Sync + 'static {
    type Error: Send + 'static;

    fn call(
        &self,
        server: &str,
        tool: &str,
        arguments: Value,
    ) -> impl Future<Output = Result<Value, Self::Error>> + Send;
}

#[derive(Debug)]
pub struct BatchExecutor<T> {
    transport: Arc<T>,
    concurrency: NonZeroUsize,
    servers: BTreeMap<String, BTreeMap<String, Policy>>,
}

impl<T: McpTransport> BatchExecutor<T> {
    pub fn new(transport: T, concurrency: NonZeroUsize) -> Self {
        Self {
            transport: Arc::new(transport),
            concurrency,
            servers: BTreeMap::new(),
        }
    }

    /// Register one exact host selector with its trusted MCP tool description.
    /// Interaction can tighten an allow, but never relax an explicit deny.
    pub fn register(&mut self, server: &str, tool: &str, policy: Policy, description: &Value) {
        let effective = if policy == Policy::Allow
            && description["_meta"]["anthropic/requiresUserInteraction"] == true
        {
            Policy::Ask
        } else {
            policy
        };
        self.servers
            .entry(server.to_owned())
            .or_default()
            .insert(tool.to_owned(), effective);
    }

    fn policy(&self, call: &McpCall) -> Policy {
        for name in [&call.server, &call.tool] {
            if name.is_empty()
                || name.to_ascii_lowercase().contains(".mcp.json")
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
                || matches!(name.as_str(), "." | "..")
            {
                return Policy::Deny;
            }
        }
        self.servers
            .get(&call.server)
            .and_then(|tools| tools.get(&call.tool))
            .copied()
            .unwrap_or(Policy::Deny)
    }

    /// Results retain input order. Ask and denied calls never reach the transport.
    /// Dropping the batch cancels outstanding transport futures.
    pub async fn execute(&self, calls: Vec<McpCall>) -> Result<Vec<Outcome<T::Error>>, JoinError> {
        let mut pending = JoinSet::new();
        let mut results = Vec::new();
        results.resize_with(calls.len(), || Outcome::Denied);
        let mut calls = calls.into_iter().enumerate();
        loop {
            for (index, call) in calls.by_ref() {
                match self.policy(&call) {
                    Policy::Deny => continue,
                    Policy::Ask => {
                        results[index] = Outcome::Ask;
                        continue;
                    }
                    Policy::Allow => {}
                }
                let transport = Arc::clone(&self.transport);
                pending.spawn(async move {
                    let result = transport
                        .call(&call.server, &call.tool, call.arguments)
                        .await;
                    let outcome = match result {
                        Ok(value) => Outcome::Completed(project(value, call.fields)),
                        Err(error) => Outcome::Failed(error),
                    };
                    (index, outcome)
                });
                if pending.len() == self.concurrency.get() {
                    break;
                }
            }
            let Some(next) = pending.join_next().await else {
                break;
            };
            let (index, outcome) = next?;
            results[index] = outcome;
        }
        Ok(results)
    }
}

fn project(value: Value, fields: Option<Vec<String>>) -> Value {
    let Some(fields) = fields else { return value };
    Value::Object(
        fields
            .into_iter()
            .filter_map(|field| {
                let selected = field.split('.').try_fold(&value, |obj, key| obj.get(key))?;
                Some((field, selected.clone()))
            })
            .collect(),
    )
}

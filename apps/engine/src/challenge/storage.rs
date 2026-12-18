use std::{error::Error, time::Duration};

use serde::Deserialize;
use serde_json::json;
use waf::{
    module::{CallContext, Client},
    redis_state,
};

type StorageError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
pub(super) enum Storage {
    Direct(redis_state::Store),
    Module(Client),
}

impl Storage {
    pub async fn device_score_for(
        &self,
        context: Option<&CallContext>,
        device: &str,
        operation: &str,
        epoch: &str,
        account: &str,
    ) -> Result<String, StorageError> {
        match self {
            Self::Direct(store) => Ok(store
                .device_score_with_context(device, operation, epoch, account, context)
                .await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    result: String,
                }
                let payload =
                    json!({"key":device,"operation_id":operation,"index":epoch,"value":account});
                let reply: Reply = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout(
                                context,
                                "redis.device-score",
                                payload,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                    None => {
                        client
                            .call_with_timeout(
                                "redis.device-score",
                                payload,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                };
                Ok(reply.result)
            }
        }
    }
    pub async fn device_member_for(
        &self,
        context: Option<&CallContext>,
        device: &str,
        epoch: &str,
        account: &str,
        operation: &str,
        generation: &str,
    ) -> Result<String, StorageError> {
        match self {
            Self::Direct(store) => Ok(store
                .device_member_with_context(device, epoch, account, operation, generation, context)
                .await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    outcome: String,
                }
                let payload = json!({"key":device,"index":epoch,"value":account,"operation_id":operation,"generation":generation});
                let reply: Reply = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout(
                                context,
                                "redis.device-member",
                                payload,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                    None => {
                        client
                            .call_with_timeout(
                                "redis.device-member",
                                payload,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                };
                Ok(reply.outcome)
            }
        }
    }
    pub async fn registry_page_for(
        &self,
        context: Option<&CallContext>,
        registry: &str,
        cursor: &str,
    ) -> Result<Vec<String>, StorageError> {
        match self {
            Self::Direct(store) => Ok(store
                .registry_page_with_context(registry, cursor, context)
                .await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    sites: Vec<String>,
                }
                let request = json!({"registry":registry, "value":cursor});
                let reply: Reply = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout(
                                context,
                                "redis.registry-page",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                    None => {
                        client
                            .call_with_timeout(
                                "redis.registry-page",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                };
                Ok(reply.sites)
            }
        }
    }
    pub async fn indexed_values_for(
        &self,
        context: Option<&CallContext>,
        index: &str,
        from: i64,
        until: i64,
        cursor: &str,
    ) -> Result<(String, Vec<String>), StorageError> {
        match self {
            Self::Direct(store) => Ok(store
                .indexed_values_with_context(index, from, until, cursor, context)
                .await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    cursor: String,
                    values: Vec<String>,
                }
                let request =
                    json!({"index": index, "epoch": from, "delta": until, "value": cursor});
                let reply: Reply = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout(
                                context,
                                "redis.indexed-values",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                    None => {
                        client
                            .call_with_timeout(
                                "redis.indexed-values",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                };
                Ok((reply.cursor, reply.values))
            }
        }
    }
    pub async fn indexed_create_for(
        &self,
        context: Option<&CallContext>,
        key: &str,
        index: &str,
        value: &str,
        issued_ms: i64,
        ttl: Duration,
        registry: &str,
        site: &str,
    ) -> Result<bool, StorageError> {
        match self {
            Self::Direct(store) => Ok(store
                .indexed_create_registered_with_context(
                    key,
                    index,
                    value,
                    issued_ms,
                    ttl,
                    Some((registry, site)),
                    context,
                )
                .await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    created: bool,
                }
                let request = json!({"key":key,"index":index,"value":value,"epoch":issued_ms,"ttl_ms":ttl.as_millis() as u64,"registry":registry,"site":site});
                let reply: Reply = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout(
                                context,
                                "redis.indexed-create",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                    None => {
                        client
                            .call_with_timeout(
                                "redis.indexed-create",
                                request,
                                Duration::from_millis(500),
                            )
                            .await?
                    }
                };
                Ok(reply.created)
            }
        }
    }
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct(_))
    }

    pub async fn ready(&self, context: Option<&CallContext>) -> bool {
        match self {
            Self::Direct(store) => tokio::time::timeout(Duration::from_millis(500), store.ping())
                .await
                .is_ok_and(|result| result.is_ok()),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    ready: bool,
                }
                let result = match context {
                    Some(context) => {
                        client
                            .call_with_context_timeout::<_, Reply>(
                                context,
                                "redis.status",
                                (),
                                Duration::from_millis(500),
                            )
                            .await
                    }
                    None => {
                        client
                            .call_with_timeout::<_, Reply>(
                                "redis.status",
                                (),
                                Duration::from_millis(500),
                            )
                            .await
                    }
                };
                result.is_ok_and(|reply| reply.ready)
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.get(key).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    found: bool,
                    value: String,
                }
                let reply: Reply = client
                    .call_with_timeout("redis.get", json!({"key": key}), Duration::from_millis(500))
                    .await?;
                Ok(reply.found.then_some(reply.value))
            }
        }
    }

    pub async fn get_with_context(
        &self,
        context: &CallContext,
        key: &str,
    ) -> Result<Option<String>, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.get(key).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    found: bool,
                    value: String,
                }
                let reply: Reply = client
                    .call_with_context_timeout(
                        context,
                        "redis.get",
                        json!({"key": key}),
                        Duration::from_millis(500),
                    )
                    .await?;
                Ok(reply.found.then_some(reply.value))
            }
        }
    }

    pub async fn get_for(
        &self,
        context: Option<&CallContext>,
        key: &str,
    ) -> Result<Option<String>, StorageError> {
        match context {
            Some(context) => self.get_with_context(context, key).await,
            None => self.get(key).await,
        }
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.compare_and_swap(key, expected, value, ttl).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    updated: bool,
                }
                let reply: Reply = client.call_with_timeout("redis.compare-set", json!({
                    "key": key, "expected": expected, "value": value, "ttl_ms": ttl.as_millis() as u64,
                }), Duration::from_millis(500)).await?;
                Ok(reply.updated)
            }
        }
    }

    pub async fn compare_and_swap_with_context(
        &self,
        context: &CallContext,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match self {
            Self::Direct(store) => Ok(store.compare_and_swap(key, expected, value, ttl).await?),
            Self::Module(client) => {
                #[derive(Deserialize)]
                struct Reply {
                    updated: bool,
                }
                let reply: Reply = client
                    .call_with_context_timeout(
                        context,
                        "redis.compare-set",
                        json!({
                            "key": key,
                            "expected": expected,
                            "value": value,
                            "ttl_ms": ttl.as_millis() as u64,
                        }),
                        Duration::from_millis(500),
                    )
                    .await?;
                Ok(reply.updated)
            }
        }
    }

    pub async fn compare_and_swap_for(
        &self,
        context: Option<&CallContext>,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, StorageError> {
        match context {
            Some(context) => {
                self.compare_and_swap_with_context(context, key, expected, value, ttl)
                    .await
            }
            None => self.compare_and_swap(key, expected, value, ttl).await,
        }
    }
}

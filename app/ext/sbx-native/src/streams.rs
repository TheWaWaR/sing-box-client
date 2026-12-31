//! Live gRPC event subscriptions bridged to NSH JS callbacks via `Stop`.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures_util::StreamExt;
use nsh_core::prelude::*;
use sbx_proto::sbxd::InstanceStatus;
use sbx_proto::singbox::service_status;
use serde_json::json;
use tokio::sync::mpsc;

use crate::bridge::{DaemonClientError, InstanceClientError, SharedState};
use crate::dto::{
    clash_mode_to_value, connection_events_to_value, groups_to_value, instance_state_to_value,
    log_to_value, status_to_value, tailscale_status_to_value, vpn_status_to_value,
};

const RETRY_DELAY: Duration = Duration::from_millis(750);
const UNAVAILABLE_FALLBACK_DELAY: Duration = Duration::from_secs(5);
const REMOTE_UNSUPPORTED_RETRY_DELAY: Duration = Duration::from_secs(30);
const SOURCE_REFRESH_TICK_INTERVAL: Duration = Duration::from_secs(30);
const STREAM_INTERVAL_MS: i64 = 1000;

/// Outcome of a single stream attempt used to decide cache invalidation and backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    /// Stream reached clean EOF (`None`) while still subscribed.
    Eof,
    /// Instance API is unavailable (e.g. stopped) or no target is connected.
    ApiUnavailable,
    /// Permanent or optional-feature error (`Unimplemented`, `FailedPrecondition`, `PermissionDenied`).
    /// Never clears the shared `InstanceClient` cache; waits for a target/instance transition.
    PermanentUnsupported,
    /// Transient transport/server error (`Unavailable`, `Unknown`, `Cancelled`, `Internal`, I/O).
    TransportError,
}

fn classify_tonic_status(status: &tonic::Status) -> StreamOutcome {
    match status.code() {
        tonic::Code::Unimplemented
        | tonic::Code::FailedPrecondition
        | tonic::Code::PermissionDenied => StreamOutcome::PermanentUnsupported,
        _ => StreamOutcome::TransportError,
    }
}

fn classify_rpc_error(err: &sbx_rpc::RpcError) -> StreamOutcome {
    match err {
        sbx_rpc::RpcError::ApiUnavailable => StreamOutcome::ApiUnavailable,
        sbx_rpc::RpcError::Status(status) => classify_tonic_status(status),
        sbx_rpc::RpcError::Transport(_)
        | sbx_rpc::RpcError::Io(_)
        | sbx_rpc::RpcError::InvalidUri(_) => StreamOutcome::TransportError,
    }
}

fn classify_instance_client_error(err: &InstanceClientError) -> StreamOutcome {
    match err {
        InstanceClientError::NoTarget => StreamOutcome::ApiUnavailable,
        InstanceClientError::Rpc(rpc_err) => classify_rpc_error(rpc_err),
    }
}

/// Supported event names for `SbxClient.on(event, listener)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriptionEvent {
    State,
    Status,
    Groups,
    Connections,
    Logs,
    ClashMode,
    Tailscale,
    Vpn,
    SourceRefresh,
}

impl SubscriptionEvent {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "state" => Some(Self::State),
            "status" => Some(Self::Status),
            "groups" => Some(Self::Groups),
            "connections" => Some(Self::Connections),
            "logs" => Some(Self::Logs),
            "clash_mode" | "clashMode" => Some(Self::ClashMode),
            "tailscale" => Some(Self::Tailscale),
            "vpn" => Some(Self::Vpn),
            "source_refresh" | "sourceRefresh" => Some(Self::SourceRefresh),
            _ => None,
        }
    }
}

/// Starts a background gRPC stream for `event` and posts JSON payloads to `listener`
/// on the engine thread until `Stop` is called/dropped or `SbxClient` is disposed.
pub(crate) fn subscribe(
    state: SharedState,
    event: String,
    listener: Callback<String>,
    cx: CallCx<'_>,
) -> Stop {
    let Some(kind) = SubscriptionEvent::parse(&event) else {
        return Stop::new(|| {});
    };
    if state.is_disposed() {
        return Stop::new(|| {});
    }

    let stopped = Arc::new(AtomicBool::new(false));
    let abort_slot: Arc<std::sync::Mutex<Option<tokio::task::AbortHandle>>> =
        Arc::new(std::sync::Mutex::new(None));
    let pump_slot: Rc<RefCell<Option<Spawned<()>>>> = Rc::new(RefCell::new(None));

    let stopped_for_task = Arc::clone(&stopped);
    let abort_for_task = Arc::clone(&abort_slot);
    let pump_for_task = Rc::clone(&pump_slot);

    // Start via `CallCx::start` to enter the core's executor context, then immediately
    // hand off to `spawn(...)` so `async_calls_pending` clears right away.
    cx.start(async move {
        if stopped_for_task.load(Ordering::SeqCst) || state.is_disposed() {
            return;
        }

        let (tx, mut rx) = mpsc::channel::<String>(128);
        let bg_stopped = Arc::clone(&stopped_for_task);
        let bg_state = Arc::clone(&state);

        let bg_handle = background(async move {
            run_stream_loop(bg_state, kind, tx, bg_stopped).await;
        });

        let abort_handle = bg_handle.abort_handle();
        state.register_subscription(abort_handle.clone());
        if let Ok(mut slot) = abort_for_task.lock() {
            *slot = Some(abort_handle.clone());
        }
        if stopped_for_task.load(Ordering::SeqCst) || state.is_disposed() {
            abort_handle.abort();
            return;
        }

        // Engine-thread pump: exits automatically when `bg_handle` aborts and drops `tx`,
        // or when explicitly canceled via `Stop`.
        let pump_stopped = Arc::clone(&stopped_for_task);
        let pump = spawn(async move {
            while let Some(payload) = rx.recv().await {
                if pump_stopped.load(Ordering::SeqCst) {
                    break;
                }
                listener.post(payload);
            }
        });
        *pump_for_task.borrow_mut() = Some(pump);
    });

    Stop::new(move || {
        stopped.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = abort_slot.lock() {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
        if let Some(pump) = pump_slot.borrow_mut().take() {
            pump.cancel();
        }
    })
}

async fn wait_for_target_change(
    state: &SharedState,
    since_gen: u64,
    fallback: Option<Duration>,
) {
    let notified = state.target_notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if state.target_generation() != since_gen || state.is_disposed() {
        return;
    }
    match fallback {
        Some(timeout) => {
            let _ = tokio::time::timeout(timeout, notified).await;
        }
        None => {
            notified.await;
        }
    }
}

async fn run_stream_loop(
    state: SharedState,
    kind: SubscriptionEvent,
    tx: mpsc::Sender<String>,
    stopped: Arc<AtomicBool>,
) {
    let mut last_remote_state: Option<(&'static str, String)> = None;
    let mut remote_gen: Option<u64> = None;

    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() && !tx.is_closed() {
        let gen_before = state.target_generation();
        if remote_gen != Some(gen_before) {
            remote_gen = Some(gen_before);
            last_remote_state = None;
        }
        let outcome = match kind {
            SubscriptionEvent::State => {
                stream_daemon_state(&state, &tx, &stopped, &mut last_remote_state).await
            }
            SubscriptionEvent::Status => stream_status(&state, &tx, &stopped).await,
            SubscriptionEvent::Groups => stream_groups(&state, &tx, &stopped).await,
            SubscriptionEvent::Connections => stream_connections(&state, &tx, &stopped).await,
            SubscriptionEvent::Logs => stream_logs(&state, &tx, &stopped).await,
            SubscriptionEvent::ClashMode => stream_clash_mode(&state, &tx, &stopped).await,
            SubscriptionEvent::Tailscale => stream_tailscale(&state, &tx, &stopped).await,
            SubscriptionEvent::Vpn => stream_vpn(&state, &tx, &stopped).await,
            SubscriptionEvent::SourceRefresh => stream_source_refresh(&state, &tx, &stopped).await,
        };

        if stopped.load(Ordering::SeqCst) || state.is_disposed() || tx.is_closed() {
            break;
        }

        match outcome {
            StreamOutcome::PermanentUnsupported => {
                // Never clear the shared InstanceClient cache on optional/permanent errors.
                // On Remote targets, retry periodically with bounded backoff so features enabled
                // after a remote config reload recover automatically without sleeping forever.
                let fallback = if state.is_remote_target().await {
                    Some(REMOTE_UNSUPPORTED_RETRY_DELAY)
                } else {
                    None
                };
                wait_for_target_change(&state, gen_before, fallback).await;
            }
            StreamOutcome::ApiUnavailable => {
                // Instance stopped or not yet connected: sleep on target_notify with 5s fallback.
                wait_for_target_change(&state, gen_before, Some(UNAVAILABLE_FALLBACK_DELAY)).await;
            }
            StreamOutcome::TransportError | StreamOutcome::Eof => {
                if kind != SubscriptionEvent::State {
                    // Instance may have stopped or restarted on a new ephemeral port; clear cache
                    // if the target generation has not already advanced.
                    state.clear_local_instance_cache_if_gen(gen_before).await;
                }
                let gen_after_clear = state.target_generation();
                wait_for_target_change(&state, gen_after_clear, Some(RETRY_DELAY)).await;
            }
        }
    }
}

async fn send_json(tx: &mpsc::Sender<String>, val: serde_json::Value) -> bool {
    match serde_json::to_string(&val) {
        Ok(text) => tx.send(text).await.is_ok(),
        Err(_) => true,
    }
}

fn remote_service_status_str(raw: i32) -> &'static str {
    match service_status::Type::try_from(raw) {
        Ok(service_status::Type::Starting) => "starting",
        Ok(service_status::Type::Started) => "running",
        Ok(service_status::Type::Fatal) => "failed",
        Ok(service_status::Type::Idle | service_status::Type::Stopping) | Err(_) => "stopped",
    }
}

fn remote_instance_state_value(
    status: &'static str,
    started_at_unix_ms: i64,
    last_error: &str,
) -> serde_json::Value {
    json!({
        "status": status,
        "profileId": "",
        "compiledHash": "",
        "pid": 0,
        "startedAtUnixMs": started_at_unix_ms,
        "tunActive": false,
        "systemProxyEnabled": false,
        "lastError": last_error,
        "rolledBack": false,
    })
}

async fn emit_remote_state_if_changed(
    tx: &mpsc::Sender<String>,
    last_remote_state: &mut Option<(&'static str, String)>,
    status: &'static str,
    started_at_unix_ms: i64,
    last_error: String,
) -> bool {
    if last_remote_state
        .as_ref()
        .is_some_and(|(prev_status, prev_err)| *prev_status == status && *prev_err == last_error)
    {
        return true;
    }
    *last_remote_state = Some((status, last_error.clone()));
    send_json(
        tx,
        remote_instance_state_value(status, started_at_unix_ms, &last_error),
    )
    .await
}

async fn stream_remote_instance_state(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
    last_remote_state: &mut Option<(&'static str, String)>,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => {
            let _ = emit_remote_state_if_changed(
                tx,
                last_remote_state,
                "failed",
                0,
                err.to_string(),
            )
            .await;
            return classify_instance_client_error(&err);
        }
    };

    let started_at_ms = instance
        .get_started_at()
        .await
        .ok()
        .map(|s| s.started_at)
        .unwrap_or(0);

    // Prefer sing-box StartedService.SubscribeServiceStatus when supported by the remote instance.
    match instance.subscribe_service_status().await {
        Ok(mut stream) => {
            while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
                match stream.next().await {
                    Some(Ok(msg)) => {
                        let mapped = remote_service_status_str(msg.status);
                        if !emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            mapped,
                            started_at_ms,
                            msg.error_message,
                        )
                        .await
                        {
                            return StreamOutcome::Eof;
                        }
                    }
                    Some(Err(status)) if status.code() == tonic::Code::Unimplemented => break,
                    Some(Err(status)) => {
                        let disconnect_status =
                            if status.code() == tonic::Code::Cancelled {
                                "stopped"
                            } else {
                                "failed"
                            };
                        let err_msg = if disconnect_status == "failed" {
                            format!("remote target disconnected: {}", status.message())
                        } else {
                            String::new()
                        };
                        let _ = emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            disconnect_status,
                            0,
                            err_msg,
                        )
                        .await;
                        return classify_tonic_status(&status);
                    }
                    None => {
                        let _ = emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            "stopped",
                            0,
                            String::new(),
                        )
                        .await;
                        return StreamOutcome::Eof;
                    }
                }
            }
        }
        Err(sbx_rpc::RpcError::Status(status))
            if status.code() == tonic::Code::Unimplemented =>
        {
            // Fall through to SubscribeStatus liveness monitoring below.
        }
        Err(err) => {
            let _ = emit_remote_state_if_changed(
                tx,
                last_remote_state,
                "failed",
                0,
                format!("remote target unreachable: {err}"),
            )
            .await;
            return classify_rpc_error(&err);
        }
    }

    // Fallback when SubscribeServiceStatus is unimplemented: treat active SubscribeStatus stream
    // (or successful GetVersion probe) as "running" until transport disconnects.
    match instance.subscribe_status(STREAM_INTERVAL_MS).await {
        Ok(mut stream) => {
            if !emit_remote_state_if_changed(
                tx,
                last_remote_state,
                "running",
                started_at_ms,
                String::new(),
            )
            .await
            {
                return StreamOutcome::Eof;
            }
            while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
                match stream.next().await {
                    Some(Ok(_)) => {
                        if !emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            "running",
                            started_at_ms,
                            String::new(),
                        )
                        .await
                        {
                            return StreamOutcome::Eof;
                        }
                    }
                    Some(Err(status)) => {
                        let _ = emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            "failed",
                            0,
                            format!("remote target disconnected: {}", status.message()),
                        )
                        .await;
                        return classify_tonic_status(&status);
                    }
                    None => {
                        let _ = emit_remote_state_if_changed(
                            tx,
                            last_remote_state,
                            "stopped",
                            0,
                            String::new(),
                        )
                        .await;
                        return StreamOutcome::Eof;
                    }
                }
            }
            StreamOutcome::Eof
        }
        Err(err) => {
            let _ = emit_remote_state_if_changed(
                tx,
                last_remote_state,
                "failed",
                0,
                format!("remote target unreachable: {err}"),
            )
            .await;
            classify_rpc_error(&err)
        }
    }
}

async fn stream_daemon_state(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
    last_remote_state: &mut Option<(&'static str, String)>,
) -> StreamOutcome {
    let mut daemon = match state.daemon_client_typed().await {
        Ok(d) => d,
        Err(DaemonClientError::RemoteTarget) => {
            return stream_remote_instance_state(state, tx, stopped, last_remote_state).await;
        }
        Err(DaemonClientError::NoTarget) => return StreamOutcome::ApiUnavailable,
    };
    let mut stream = match daemon.subscribe_instance_state().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    let mut last_instance_sig: Option<(i32, u32)> = None;
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                let sig = (msg.status, msg.pid);
                match last_instance_sig {
                    Some(prev) if prev != sig => {
                        // Instance status or PID changed (e.g. external start/reload/stop):
                        // clear cached local InstanceClient and wake all telemetry streams immediately.
                        state.clear_local_instance_cache().await;
                    }
                    None if msg.status == InstanceStatus::Running as i32
                        && !state.has_cached_local_instance().await =>
                    {
                        state.notify_target_waiters();
                    }
                    _ => {}
                }
                last_instance_sig = Some(sig);

                if !send_json(tx, instance_state_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_status(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_status(STREAM_INTERVAL_MS).await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, status_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_groups(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_groups().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, groups_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_connections(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_connections(STREAM_INTERVAL_MS).await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, connection_events_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_logs(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_log().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, log_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_clash_mode(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_clash_mode().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, clash_mode_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_tailscale(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_tailscale_status().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, tailscale_status_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_vpn(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &AtomicBool,
) -> StreamOutcome {
    let mut instance = match state.instance_client_rpc().await {
        Ok(i) => i,
        Err(err) => return classify_instance_client_error(&err),
    };
    let mut stream = match instance.subscribe_vpn_status().await {
        Ok(s) => s,
        Err(err) => return classify_rpc_error(&err),
    };
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() {
        match stream.next().await {
            Some(Ok(msg)) => {
                if !send_json(tx, vpn_status_to_value(&msg)).await {
                    return StreamOutcome::Eof;
                }
            }
            Some(Err(status)) => return classify_tonic_status(&status),
            None => return StreamOutcome::Eof,
        }
    }
    StreamOutcome::Eof
}

async fn stream_source_refresh(
    state: &SharedState,
    tx: &mpsc::Sender<String>,
    stopped: &Arc<AtomicBool>,
) -> StreamOutcome {
    while !stopped.load(Ordering::SeqCst) && !state.is_disposed() && !tx.is_closed() {
        let events = state.check_and_refresh_due_sources().await;
        for ev in events {
            if !send_json(tx, ev).await {
                return StreamOutcome::Eof;
            }
        }
        tokio::time::sleep(SOURCE_REFRESH_TICK_INTERVAL).await;
    }
    StreamOutcome::Eof
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tonic_and_rpc_error_classification() {
        assert_eq!(
            classify_tonic_status(&tonic::Status::unimplemented("no tailscale")),
            StreamOutcome::PermanentUnsupported
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::failed_precondition("not configured")),
            StreamOutcome::PermanentUnsupported
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::permission_denied("forbidden")),
            StreamOutcome::PermanentUnsupported
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::unavailable("connection refused")),
            StreamOutcome::TransportError
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::unknown("reset")),
            StreamOutcome::TransportError
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::cancelled("cancelled")),
            StreamOutcome::TransportError
        );
        assert_eq!(
            classify_tonic_status(&tonic::Status::internal("internal")),
            StreamOutcome::TransportError
        );
        assert_eq!(
            classify_rpc_error(&sbx_rpc::RpcError::ApiUnavailable),
            StreamOutcome::ApiUnavailable
        );
        assert_eq!(
            remote_service_status_str(service_status::Type::Started as i32),
            "running"
        );
        assert_eq!(
            remote_service_status_str(service_status::Type::Starting as i32),
            "starting"
        );
        assert_eq!(
            remote_service_status_str(service_status::Type::Fatal as i32),
            "failed"
        );
        assert_eq!(
            remote_service_status_str(service_status::Type::Idle as i32),
            "stopped"
        );
    }
}

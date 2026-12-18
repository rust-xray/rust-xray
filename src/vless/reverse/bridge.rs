//! VLESS Reverse bridge parent pool and owned supervisor.

use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tokio::task::{Id as TaskId, JoinSet};
use tracing::{debug, info, warn};

use crate::dns::DnsEngine;
use crate::mux::{handle_reverse_mux_cool_inbound_with_env, MuxRouteEnv, XudpManager};
use crate::outbound::runtime::OutboundConnectRuntime;
use crate::routing::{RouteSocketMeta, RuntimeRouter};
use crate::vless::outbound::{
    read_vless_response_header, VlessOutboundDialConfig, VlessOutboundStream,
};
use crate::vless::protocol::{
    encode_vless_request, VlessCommand, VlessDestination, VlessRequest, RVS_MARKER_DOMAIN,
};
use crate::vless::reverse::control::ReverseBridgeMetrics;
use crate::vless::user_manager::VlessAuthenticatedClient;

/// Backoff between failed or completed bridge parent attempts.
pub const BRIDGE_RECONNECT_DELAY: Duration = Duration::from_secs(1);
pub const BRIDGE_MONITOR_INTERVAL: Duration = Duration::from_secs(2);
const BRIDGE_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const BRIDGE_POOL_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// Bound the total number of connecting, active, and draining parent resources.
pub const MAX_REVERSE_BRIDGE_WORKERS: usize = 32;
const MAX_INITIAL_CONNECT_ATTEMPTS: usize = 3;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const BRIDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Owns one Reverse bridge worker pool. Runtime shutdown cancels and joins its
/// monitor and every parent task; dropping the handle is a cancellation safety
/// net for early startup errors.
pub struct ReverseBridgeSupervisor {
    outbound_tag: String,
    cancel: watch::Sender<bool>,
    startup_rx: watch::Receiver<Option<Result<(), String>>>,
    task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(test)]
    test_metrics: Arc<std::sync::Mutex<Vec<Arc<ReverseBridgeMetrics>>>>,
    #[cfg(test)]
    monitor_tick_rx: watch::Receiver<u64>,
}

impl std::fmt::Debug for ReverseBridgeSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseBridgeSupervisor")
            .field("outbound_tag", &self.outbound_tag)
            .field("running", &self.task.is_some())
            .finish()
    }
}

impl ReverseBridgeSupervisor {
    /// Wait until the first parent is registered and its control child is open.
    pub async fn wait_ready(&mut self) -> std::io::Result<()> {
        let startup = tokio::time::timeout(STARTUP_TIMEOUT, async {
            loop {
                if let Some(result) = self.startup_rx.borrow().clone() {
                    return result;
                }
                if self.startup_rx.changed().await.is_err() {
                    return Err("Reverse bridge supervisor exited during startup".to_string());
                }
            }
        })
        .await;
        match startup {
            Ok(Ok(())) => Ok(()),
            Ok(Err(message)) => Err(Error::new(ErrorKind::NotConnected, message)),
            Err(_) => Err(Error::new(
                ErrorKind::TimedOut,
                format!(
                    "Reverse bridge {} did not register within {STARTUP_TIMEOUT:?}",
                    self.outbound_tag
                ),
            )),
        }
    }

    pub async fn shutdown(mut self) {
        self.cancel.send_replace(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_control_message_counts(&self) -> (usize, usize) {
        self.test_metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|metrics| metrics.test_control_message_counts())
            .fold((0, 0), |(active, drain), (next_active, next_drain)| {
                (active + next_active, drain + next_drain)
            })
    }

    #[cfg(test)]
    pub(crate) fn test_monitor_tick_count(&self) -> u64 {
        *self.monitor_tick_rx.borrow()
    }

    #[cfg(test)]
    pub(crate) async fn wait_for_monitor_tick_after(&mut self, previous: u64) {
        while *self.monitor_tick_rx.borrow_and_update() <= previous {
            if self.monitor_tick_rx.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Drop for ReverseBridgeSupervisor {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Run one registered bridge parent until the parent stream closes.
pub async fn run_reverse_bridge_parent(
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
) -> std::io::Result<()> {
    run_reverse_bridge_parent_with_metrics(
        dial,
        router,
        connect_runtime,
        Arc::new(ReverseBridgeMetrics::new()),
        None,
    )
    .await
}

pub(crate) async fn run_reverse_bridge_parent_with_metrics(
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
    metrics: Arc<ReverseBridgeMetrics>,
    stats: Option<crate::stats::StatsState>,
) -> std::io::Result<()> {
    let (mut stream, route_env) =
        register_reverse_bridge_parent(0, dial, router, connect_runtime, stats.as_ref()).await?;
    metrics.mark_parent_ready();
    let reverse_tag = dial.reverse_tag.as_deref().unwrap_or("unknown");
    let result = handle_reverse_mux_cool_inbound_with_env(
        &mut stream,
        DnsEngine::shared(),
        route_env,
        metrics,
    )
    .await
    .map_err(|err| Error::new(err.kind(), format!("reverse bridge mux session: {err}")));
    if result.is_ok() {
        debug!(reverse_tag, "reverse bridge parent closed cleanly");
    }
    result
}

async fn register_reverse_bridge_parent(
    parent_id: u64,
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
    stats: Option<&crate::stats::StatsState>,
) -> std::io::Result<(VlessOutboundStream, MuxRouteEnv)> {
    let reverse_tag = dial
        .reverse_tag
        .as_deref()
        .ok_or_else(|| invalid("reverse bridge: dial config is missing reverse tag"))?;

    let mut stream = crate::vless::outbound::connect_vless_server_stream(dial, connect_runtime)
        .await
        .map_err(|err| {
            Error::new(
                err.kind(),
                format!(
                    "reverse bridge portal dial {:?}: {err}",
                    dial.server_destination()
                ),
            )
        })?;
    let request = VlessRequest {
        version: 0,
        user_id: dial.user_id,
        command: VlessCommand::Rvs,
        destination: VlessDestination::Domain(RVS_MARKER_DOMAIN.to_string(), 0),
        additional_info: Vec::new(),
    };
    stream.write_all(&encode_vless_request(&request)?).await?;
    let (version, _addons) = read_vless_response_header(&mut stream).await?;
    if version != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("reverse bridge: unsupported portal response version: {version}"),
        ));
    }
    info!(
        parent_id,
        reverse_tag, "reverse bridge parent registered with portal"
    );

    let route_env = MuxRouteEnv {
        router: Arc::clone(router),
        inbound_tag: reverse_tag.to_string(),
        auth: VlessAuthenticatedClient {
            id: dial.user_id,
            email: None,
            flow: None,
            level: None,
            testseed: crate::vless::UPSTREAM_DEFAULT_TESTSEED,
            inbound_tag: reverse_tag.to_string(),
            reverse_tag: dial.reverse_tag.clone(),
        },
        socket_meta: RouteSocketMeta::default(),
        sniffing_enabled: false,
        vision_mux_udp_only: false,
        udp_idle_timeout: Duration::from_secs(300),
        policy: crate::vless::VlessInboundPolicy::default(),
        stats: stats.and_then(|state| {
            state.session_for_inbound_tag(reverse_tag.to_string(), None, None, None)
        }),
        xudp: XudpManager::shared(),
        #[cfg(test)]
        test_dispatch_counter: None,
    };
    Ok((stream, route_env))
}

/// Start a bounded bridge pool. Call `wait_ready` during startup to require a
/// registered parent; retaining the handle makes pending startup cancellable.
pub fn spawn_reverse_bridge(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
) -> ReverseBridgeSupervisor {
    spawn_reverse_bridge_with_stats(outbound_tag, dial, router, connect_runtime, None)
}

pub fn spawn_reverse_bridge_with_stats(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
    stats: Option<crate::stats::StatsState>,
) -> ReverseBridgeSupervisor {
    spawn_reverse_bridge_with_cap(
        outbound_tag,
        dial,
        router,
        connect_runtime,
        stats,
        MAX_REVERSE_BRIDGE_WORKERS,
    )
}

#[cfg(test)]
pub(crate) fn spawn_reverse_bridge_with_test_cap(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
    worker_cap: usize,
) -> ReverseBridgeSupervisor {
    spawn_reverse_bridge_with_cap(
        outbound_tag,
        dial,
        router,
        connect_runtime,
        None,
        worker_cap,
    )
}

fn spawn_reverse_bridge_with_cap(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
    stats: Option<crate::stats::StatsState>,
    worker_cap: usize,
) -> ReverseBridgeSupervisor {
    let (cancel, cancel_rx) = watch::channel(false);
    let (startup_tx, startup_rx) = watch::channel(None::<Result<(), String>>);
    #[cfg(test)]
    let test_metrics = Arc::new(std::sync::Mutex::new(Vec::new()));
    #[cfg(test)]
    let (monitor_tick_tx, monitor_tick_rx) = watch::channel(0u64);
    let task = tokio::spawn(run_reverse_bridge_pool(
        outbound_tag.clone(),
        dial,
        router,
        connect_runtime,
        stats,
        cancel_rx,
        startup_tx,
        worker_cap.max(1),
        #[cfg(test)]
        Arc::clone(&test_metrics),
        #[cfg(test)]
        monitor_tick_tx,
    ));

    ReverseBridgeSupervisor {
        outbound_tag,
        cancel,
        startup_rx,
        task: Some(task),
        #[cfg(test)]
        test_metrics,
        #[cfg(test)]
        monitor_tick_rx,
    }
}

struct BridgePoolSlot {
    id: u64,
    task_id: TaskId,
    metrics: Arc<ReverseBridgeMetrics>,
}

struct BridgeWorkerCompletion {
    id: u64,
    result: std::io::Result<()>,
}

#[allow(clippy::too_many_arguments)]
async fn run_reverse_bridge_pool(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
    stats: Option<crate::stats::StatsState>,
    mut cancel_rx: watch::Receiver<bool>,
    startup_tx: watch::Sender<Option<Result<(), String>>>,
    worker_cap: usize,
    #[cfg(test)] test_metrics: Arc<std::sync::Mutex<Vec<Arc<ReverseBridgeMetrics>>>>,
    #[cfg(test)] monitor_tick_tx: watch::Sender<u64>,
) {
    let (worker_ready_tx, mut worker_ready_rx) = mpsc::channel::<u64>(worker_cap);
    let mut workers = Vec::new();
    let mut tasks = JoinSet::new();
    let mut next_worker_id = 1u64;
    let mut initial_attempts = 1usize;
    let mut startup_complete = false;
    let mut retry_at = tokio::time::Instant::now();
    let mut saturation_reported = false;
    let mut monitor = tokio::time::interval(BRIDGE_MONITOR_INTERVAL);
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    spawn_bridge_worker(
        &mut tasks,
        &mut workers,
        next_worker_id,
        &dial,
        &router,
        &connect_runtime,
        stats.as_ref(),
        cancel_rx.clone(),
        worker_ready_tx.clone(),
        #[cfg(test)]
        &test_metrics,
    );
    next_worker_id = next_worker_id.wrapping_add(1);

    loop {
        tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            Some(worker_id) = worker_ready_rx.recv(), if !startup_complete => {
                if workers.iter().any(|worker: &BridgePoolSlot| worker.id == worker_id) {
                    startup_complete = true;
                    startup_tx.send_replace(Some(Ok(())));
                    info!(outbound_tag, worker_id, "Reverse bridge supervisor has a registered control session");
                }
            }
            // An empty JoinSet is a normal pool state after a parent EOF;
            // keep the monitor alive so it can schedule the bounded retry.
            joined = tasks.join_next_with_id(), if !tasks.is_empty() => {
                match joined {
                    Some(Ok((task_id, completed))) => {
                        workers.retain(|worker| worker.task_id != task_id);
                        if let Err(err) = completed.result {
                            warn!(outbound_tag, worker_id = completed.id, error = %err, "Reverse bridge parent worker ended");
                        } else {
                            debug!(outbound_tag, worker_id = completed.id, "Reverse bridge parent worker ended");
                        }
                        retry_at = tokio::time::Instant::now() + BRIDGE_RECONNECT_DELAY;
                        if !startup_complete
                            && workers.is_empty()
                            && initial_attempts >= MAX_INITIAL_CONNECT_ATTEMPTS
                        {
                            startup_tx.send_replace(Some(Err(format!(
                                "Reverse bridge {outbound_tag} failed its initial RVS registration after {initial_attempts} attempts"
                            ))));
                        }
                    }
                    Some(Err(join_error)) => {
                        workers.retain(|worker| worker.task_id != join_error.id());
                        warn!(outbound_tag, error = %join_error, "Reverse bridge worker task failed");
                        retry_at = tokio::time::Instant::now() + BRIDGE_RECONNECT_DELAY;
                        if !startup_complete && workers.is_empty() && initial_attempts >= MAX_INITIAL_CONNECT_ATTEMPTS {
                            startup_tx.send_replace(Some(Err(format!(
                                "Reverse bridge {outbound_tag} failed its initial worker task after {initial_attempts} attempts"
                            ))));
                        }
                    }
                    None => break,
                }
            }
            _ = monitor.tick() => {
                #[cfg(test)]
                monitor_tick_tx.send_modify(|ticks| *ticks = ticks.wrapping_add(1));
                let now = tokio::time::Instant::now();
                if !startup_complete {
                    if workers.is_empty() && now >= retry_at {
                        spawn_bridge_worker(
                            &mut tasks,
                            &mut workers,
                            next_worker_id,
                            &dial,
                            &router,
                            &connect_runtime,
                            stats.as_ref(),
                            cancel_rx.clone(),
                            worker_ready_tx.clone(),
                            #[cfg(test)]
                            &test_metrics,
                        );
                        next_worker_id = next_worker_id.wrapping_add(1);
                        initial_attempts = initial_attempts.saturating_add(1);
                    }
                    continue;
                }

                for worker in &workers {
                    if !worker.metrics.is_active()
                        && worker.metrics.control_opened()
                        && worker.metrics.active_connections() == 0
                    {
                        // Load metrics may lag a Mux admission that is awaiting
                        // setup. Retirement shares the owner-side admission gate.
                        if worker.metrics.request_empty_parent_retirement() {
                            info!(
                                outbound_tag,
                                worker_id = worker.id,
                                retirement_reason = "empty_draining_parent",
                                "Reverse bridge parent retirement requested"
                            );
                        }
                    }
                }

                let active: Vec<_> = workers
                    .iter()
                    .filter(|worker| worker.metrics.is_active())
                    .collect();
                let active_connections = active
                    .iter()
                    .map(|worker| worker.metrics.active_connections())
                    .collect::<Vec<_>>();
                let need_worker = bridge_pool_needs_worker(&active_connections);
                let has_pending = workers.iter().any(|worker| {
                    !worker.metrics.control_opened() && !worker.metrics.is_shutdown_requested()
                });
                if should_spawn_bridge_worker(
                    need_worker,
                    has_pending,
                    now >= retry_at,
                    workers.len(),
                    worker_cap,
                ) {
                    saturation_reported = false;
                    spawn_bridge_worker(
                        &mut tasks,
                        &mut workers,
                        next_worker_id,
                        &dial,
                        &router,
                        &connect_runtime,
                        stats.as_ref(),
                        cancel_rx.clone(),
                        worker_ready_tx.clone(),
                        #[cfg(test)]
                        &test_metrics,
                    );
                    next_worker_id = next_worker_id.wrapping_add(1);
                } else if need_worker && workers.len() >= worker_cap {
                    if !saturation_reported {
                        warn!(
                            outbound_tag,
                            worker_cap,
                            "Reverse bridge worker cap reached; preserving owned parents and waiting for capacity"
                        );
                    }
                    saturation_reported = true;
                } else {
                    saturation_reported = false;
                }
            }
        }
    }

    for worker in &workers {
        worker.metrics.request_shutdown();
    }
    let joined = tokio::time::timeout(BRIDGE_POOL_SHUTDOWN_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if joined.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    workers.clear();
    info!(
        outbound_tag,
        remaining_owned_workers = workers.len(),
        remaining_parent_tasks = tasks.len(),
        "Reverse bridge supervisor stopped"
    );
    if !startup_complete && startup_tx.borrow().is_none() {
        startup_tx.send_replace(Some(Err(format!(
            "Reverse bridge {outbound_tag} supervisor stopped before initial registration"
        ))));
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_bridge_worker(
    tasks: &mut JoinSet<BridgeWorkerCompletion>,
    workers: &mut Vec<BridgePoolSlot>,
    id: u64,
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
    stats: Option<&crate::stats::StatsState>,
    cancel_rx: watch::Receiver<bool>,
    ready_tx: mpsc::Sender<u64>,
    #[cfg(test)] test_metrics: &std::sync::Mutex<Vec<Arc<ReverseBridgeMetrics>>>,
) {
    let owned_workers = workers.len() + 1;
    let pending_dials = workers
        .iter()
        .filter(|worker| {
            !worker.metrics.control_opened() && !worker.metrics.is_shutdown_requested()
        })
        .count()
        + 1;
    info!(
        outbound_tag = dial.reverse_tag.as_deref().unwrap_or("unknown"),
        worker_id = id,
        owned_workers,
        pending_dials,
        "Reverse bridge worker task spawned"
    );
    let metrics = Arc::new(ReverseBridgeMetrics::new());
    metrics.set_parent_id(id);
    #[cfg(test)]
    test_metrics
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(Arc::clone(&metrics));
    let worker_metrics = Arc::clone(&metrics);
    let dial = dial.clone();
    let router = Arc::clone(router);
    let connect_runtime = Arc::clone(connect_runtime);
    let stats = stats.cloned();
    let task_id = tasks
        .spawn(async move {
            let result = run_managed_bridge_worker(
                id,
                &dial,
                &router,
                &connect_runtime,
                worker_metrics,
                stats,
                cancel_rx,
                ready_tx,
            )
            .await;
            BridgeWorkerCompletion { id, result }
        })
        .id();
    workers.push(BridgePoolSlot {
        id,
        task_id,
        metrics,
    });
}

async fn run_managed_bridge_worker(
    id: u64,
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
    metrics: Arc<ReverseBridgeMetrics>,
    stats: Option<crate::stats::StatsState>,
    mut cancel_rx: watch::Receiver<bool>,
    ready_tx: mpsc::Sender<u64>,
) -> std::io::Result<()> {
    let registration = tokio::select! {
        _ = wait_for_cancel(&mut cancel_rx) => return Ok(()),
        result = tokio::time::timeout(
            BRIDGE_CONNECT_TIMEOUT,
            register_reverse_bridge_parent(id, dial, router, connect_runtime, stats.as_ref()),
        ) => result.map_err(|_| Error::new(
            ErrorKind::TimedOut,
            format!("Reverse bridge parent registration exceeded {BRIDGE_CONNECT_TIMEOUT:?}"),
        ))??,
    };
    let (stream, route_env) = registration;
    metrics.mark_parent_ready();
    let mut parent_task = JoinSet::new();
    let parent_metrics = Arc::clone(&metrics);
    parent_task.spawn(async move {
        let mut stream = stream;
        handle_reverse_mux_cool_inbound_with_env(
            &mut stream,
            DnsEngine::shared(),
            route_env,
            parent_metrics,
        )
        .await
    });

    let mut ready_sent = false;
    loop {
        tokio::select! {
            _ = metrics.wait_initial_active(), if !ready_sent => {
                ready_sent = true;
                let _ = ready_tx.try_send(id);
            }
            joined = parent_task.join_next() => {
                let result = map_parent_join(joined);
                #[cfg(test)]
                metrics.wait_worker_completion_barrier().await;
                return result;
            }
            _ = wait_for_cancel(&mut cancel_rx) => {
                metrics.request_shutdown();
                let joined = tokio::time::timeout(
                    BRIDGE_SHUTDOWN_GRACE,
                    parent_task.join_next(),
                )
                .await;
                if let Ok(Some(joined)) = joined {
                    return map_parent_join(Some(joined));
                }
                parent_task.abort_all();
                while parent_task.join_next().await.is_some() {}
                return Ok(());
            }
        }
    }
}

fn map_parent_join(
    joined: Option<Result<std::io::Result<()>, tokio::task::JoinError>>,
) -> std::io::Result<()> {
    match joined {
        Some(Ok(result)) => result,
        Some(Err(err)) => Err(Error::other(format!(
            "Reverse bridge Mux task failed: {err}"
        ))),
        None => Ok(()),
    }
}

async fn wait_for_cancel(receiver: &mut watch::Receiver<bool>) {
    loop {
        if *receiver.borrow() || receiver.changed().await.is_err() {
            return;
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidInput, message.into())
}

/// Upstream uses integer division and counts the persistent control child.
fn bridge_pool_needs_worker(active_connection_counts: &[u32]) -> bool {
    if active_connection_counts.is_empty() {
        return true;
    }
    let total = active_connection_counts
        .iter()
        .map(|count| u64::from(*count))
        .sum::<u64>();
    total / active_connection_counts.len() as u64 > 16
}

fn should_spawn_bridge_worker(
    need_worker: bool,
    has_pending_dial: bool,
    retry_ready: bool,
    owned_workers: usize,
    worker_cap: usize,
) -> bool {
    need_worker && !has_pending_dial && retry_ready && owned_workers < worker_cap
}

#[cfg(test)]
mod pool_tests {
    use super::{bridge_pool_needs_worker, should_spawn_bridge_worker, MAX_REVERSE_BRIDGE_WORKERS};
    use crate::vless::reverse::control::ReverseBridgeMetrics;

    #[test]
    fn scaling_uses_empty_pool_and_strict_integer_average_threshold() {
        assert!(bridge_pool_needs_worker(&[]));
        assert!(!bridge_pool_needs_worker(&[16]));
        assert!(!bridge_pool_needs_worker(&[16, 17]));
        assert!(bridge_pool_needs_worker(&[17]));
        assert!(bridge_pool_needs_worker(&[17, 18]));
        assert!(!bridge_pool_needs_worker(&[32, 1]));
        assert!(bridge_pool_needs_worker(&[33, 1]));
    }

    #[test]
    fn pending_dial_and_owned_worker_cap_bound_pool_growth() {
        assert!(should_spawn_bridge_worker(
            true,
            false,
            true,
            0,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
        assert!(!should_spawn_bridge_worker(
            true,
            true,
            true,
            0,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
        assert!(!should_spawn_bridge_worker(
            true,
            false,
            false,
            0,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
        assert!(!should_spawn_bridge_worker(
            true,
            false,
            true,
            MAX_REVERSE_BRIDGE_WORKERS,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
        assert!(should_spawn_bridge_worker(
            true,
            false,
            true,
            MAX_REVERSE_BRIDGE_WORKERS - 1,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
    }

    #[test]
    fn saturated_pool_waits_for_owned_capacity_to_release() {
        assert!(!should_spawn_bridge_worker(
            true,
            false,
            true,
            MAX_REVERSE_BRIDGE_WORKERS,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
        assert!(should_spawn_bridge_worker(
            true,
            false,
            true,
            MAX_REVERSE_BRIDGE_WORKERS - 1,
            MAX_REVERSE_BRIDGE_WORKERS
        ));
    }

    #[test]
    fn empty_retirement_is_idempotent_and_preserves_owned_children() {
        let empty = std::sync::Arc::new(ReverseBridgeMetrics::new());
        let mut shutdown = empty.shutdown_receiver();
        assert!(empty.request_empty_parent_retirement());
        assert!(shutdown.has_changed().unwrap());
        shutdown.borrow_and_update();
        assert!(!empty.request_empty_parent_retirement());
        empty.request_shutdown();
        assert!(!shutdown.has_changed().unwrap());

        let occupied = std::sync::Arc::new(ReverseBridgeMetrics::new());
        occupied.set_application_child_count(2);
        assert!(!occupied.request_empty_parent_retirement());
        assert!(!occupied.is_shutdown_requested());
        occupied.set_application_child_count(0);
        assert!(occupied.request_empty_parent_retirement());
        assert!(occupied.is_shutdown_requested());
    }

    #[tokio::test]
    async fn pending_admission_and_retirement_have_a_single_ordering() {
        let metrics = std::sync::Arc::new(ReverseBridgeMetrics::new());
        let admission = metrics.begin_child_admission().expect("admission accepted");
        assert_eq!(metrics.pending_admission_count(), 1);
        assert!(!metrics.request_empty_parent_retirement());
        admission.complete(1);
        assert_eq!(metrics.pending_admission_count(), 0);
        assert_eq!(metrics.application_child_count(), 1);
        assert!(!metrics.request_empty_parent_retirement());

        metrics.set_application_child_count(0);
        assert!(metrics.request_empty_parent_retirement());
        assert!(metrics.begin_child_admission().is_none());
    }

    #[test]
    fn drain_and_control_end_leave_fallback_admission_open_until_retirement() {
        let metrics = std::sync::Arc::new(ReverseBridgeMetrics::new());
        metrics.mark_control_open();
        metrics
            .accept_payload(&[0x08, 0x01, 0x9a, 0x06, 0x01, 0xab])
            .expect("valid DRAIN control");
        metrics.mark_control_end();
        metrics.set_active_connections(0);

        let admission = metrics
            .begin_child_admission()
            .expect("DRAIN remains a fallback parent until retirement wins");
        admission.complete(1);
        assert!(!metrics.request_empty_parent_retirement());
        assert_eq!(metrics.application_child_count(), 1);
    }

    #[test]
    fn canceled_child_setup_releases_pending_ownership_during_shutdown() {
        let metrics = std::sync::Arc::new(ReverseBridgeMetrics::new());
        let admission = metrics.begin_child_admission().expect("admission accepted");
        assert_eq!(metrics.pending_admission_count(), 1);
        metrics.request_shutdown();
        drop(admission);

        assert_eq!(metrics.pending_admission_count(), 0);
        assert_eq!(metrics.application_child_count(), 0);
        assert!(metrics.begin_child_admission().is_none());
    }

    #[test]
    fn failed_child_setup_releases_pending_ownership_for_retirement() {
        let metrics = std::sync::Arc::new(ReverseBridgeMetrics::new());
        let admission = metrics.begin_child_admission().expect("admission accepted");
        assert_eq!(metrics.pending_admission_count(), 1);

        // A setup error returns before `complete`; dropping the guard is the
        // same synchronous cleanup path used by the Mux loop's `?` exits.
        drop(admission);

        assert_eq!(metrics.pending_admission_count(), 0);
        assert_eq!(metrics.application_child_count(), 0);
        assert!(metrics.request_empty_parent_retirement());
    }

    #[test]
    fn concurrent_admission_and_retirement_share_one_linearization_point() {
        for _ in 0..64 {
            let metrics = std::sync::Arc::new(ReverseBridgeMetrics::new());
            let start = std::sync::Arc::new(std::sync::Barrier::new(3));
            let finish_admission = std::sync::Arc::new(std::sync::Barrier::new(2));
            let (admission_tx, admission_rx) = std::sync::mpsc::channel();
            let (retirement_tx, retirement_rx) = std::sync::mpsc::channel();

            let admission_metrics = std::sync::Arc::clone(&metrics);
            let admission_start = std::sync::Arc::clone(&start);
            let admission_finish = std::sync::Arc::clone(&finish_admission);
            let admission_task = std::thread::spawn(move || {
                admission_start.wait();
                let admission = admission_metrics.begin_child_admission();
                admission_tx.send(admission.is_some()).unwrap();
                admission_finish.wait();
                if let Some(admission) = admission {
                    admission.complete(1);
                }
            });

            let retirement_metrics = std::sync::Arc::clone(&metrics);
            let retirement_start = std::sync::Arc::clone(&start);
            let retirement_task = std::thread::spawn(move || {
                retirement_start.wait();
                retirement_tx
                    .send(retirement_metrics.request_empty_parent_retirement())
                    .unwrap();
            });

            start.wait();
            let admitted = admission_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("admission thread did not reach its decision");
            let retired = retirement_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("retirement thread did not reach its decision");
            assert_ne!(admitted, retired);
            finish_admission.wait();
            admission_task.join().unwrap();
            retirement_task.join().unwrap();
            assert_eq!(metrics.application_child_count() == 1, admitted);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bridge_monitor_evaluates_immediately_then_every_two_seconds() {
        let mut monitor = tokio::time::interval(super::BRIDGE_MONITOR_INTERVAL);
        monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        tokio::time::timeout(std::time::Duration::ZERO, monitor.tick())
            .await
            .expect("the first bridge monitor evaluation is immediate");
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, monitor.tick())
                .await
                .is_err()
        );

        tokio::time::advance(super::BRIDGE_MONITOR_INTERVAL).await;
        tokio::time::timeout(std::time::Duration::ZERO, monitor.tick())
            .await
            .expect("the next bridge monitor evaluation is two seconds later");
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/vless/reverse_bridge.rs"]
mod tests;

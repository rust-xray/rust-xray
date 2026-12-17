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
use crate::vless::reverse::control::{ControlState, ReverseBridgeMetrics};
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
    )
    .await
}

pub(crate) async fn run_reverse_bridge_parent_with_metrics(
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
    metrics: Arc<ReverseBridgeMetrics>,
) -> std::io::Result<()> {
    let (mut stream, route_env) =
        register_reverse_bridge_parent(dial, router, connect_runtime).await?;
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
    dial: &VlessOutboundDialConfig,
    router: &Arc<RuntimeRouter>,
    connect_runtime: &Arc<OutboundConnectRuntime>,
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
    info!(reverse_tag, "reverse bridge parent registered with portal");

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
        stats: None,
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
    spawn_reverse_bridge_with_cap(
        outbound_tag,
        dial,
        router,
        connect_runtime,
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
    spawn_reverse_bridge_with_cap(outbound_tag, dial, router, connect_runtime, worker_cap)
}

fn spawn_reverse_bridge_with_cap(
    outbound_tag: String,
    dial: VlessOutboundDialConfig,
    router: Arc<RuntimeRouter>,
    connect_runtime: Arc<OutboundConnectRuntime>,
    worker_cap: usize,
) -> ReverseBridgeSupervisor {
    let (cancel, cancel_rx) = watch::channel(false);
    let (startup_tx, startup_rx) = watch::channel(None::<Result<(), String>>);
    #[cfg(test)]
    let test_metrics = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task = tokio::spawn(run_reverse_bridge_pool(
        outbound_tag.clone(),
        dial,
        router,
        connect_runtime,
        cancel_rx,
        startup_tx,
        worker_cap.max(1),
        #[cfg(test)]
        Arc::clone(&test_metrics),
    ));

    ReverseBridgeSupervisor {
        outbound_tag,
        cancel,
        startup_rx,
        task: Some(task),
        #[cfg(test)]
        test_metrics,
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
    mut cancel_rx: watch::Receiver<bool>,
    startup_tx: watch::Sender<Option<Result<(), String>>>,
    worker_cap: usize,
    #[cfg(test)] test_metrics: Arc<std::sync::Mutex<Vec<Arc<ReverseBridgeMetrics>>>>,
) {
    let (worker_ready_tx, mut worker_ready_rx) = mpsc::channel::<u64>(worker_cap);
    let mut workers = Vec::new();
    let mut tasks = JoinSet::new();
    let mut next_worker_id = 1u64;
    let mut initial_attempts = 1usize;
    let mut startup_complete = false;
    let mut retry_at = tokio::time::Instant::now();
    let mut monitor = tokio::time::interval(BRIDGE_MONITOR_INTERVAL);
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    spawn_bridge_worker(
        &mut tasks,
        &mut workers,
        next_worker_id,
        &dial,
        &router,
        &connect_runtime,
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
                            break;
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
                            break;
                        }
                    }
                    None => break,
                }
            }
            _ = monitor.tick() => {
                let now = tokio::time::Instant::now();
                if !startup_complete {
                    if workers.is_empty() && initial_attempts < MAX_INITIAL_CONNECT_ATTEMPTS && now >= retry_at {
                        spawn_bridge_worker(
                            &mut tasks,
                            &mut workers,
                            next_worker_id,
                            &dial,
                            &router,
                            &connect_runtime,
                            cancel_rx.clone(),
                            worker_ready_tx.clone(),
                            #[cfg(test)]
                            &test_metrics,
                        );
                        next_worker_id = next_worker_id.wrapping_add(1);
                        initial_attempts += 1;
                    }
                    continue;
                }

                for worker in &workers {
                    if !worker.metrics.is_active()
                        && worker.metrics.control_opened()
                        && worker.metrics.active_connections() == 0
                    {
                        // Upstream retains a dead worker until its idle timer;
                        // releasing an empty draining parent makes room for a
                        // replacement without touching live application children.
                        worker.metrics.request_shutdown();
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
                    spawn_bridge_worker(
                        &mut tasks,
                        &mut workers,
                        next_worker_id,
                        &dial,
                        &router,
                        &connect_runtime,
                        cancel_rx.clone(),
                        worker_ready_tx.clone(),
                        #[cfg(test)]
                        &test_metrics,
                    );
                    next_worker_id = next_worker_id.wrapping_add(1);
                } else if need_worker && workers.len() >= worker_cap {
                    let states = workers
                        .iter()
                        .map(|worker| (worker.id, worker.metrics.as_ref()))
                        .collect::<Vec<_>>();
                    if let Some(worker_id) = request_draining_capacity_reap(&states) {
                        if let Some(worker) = workers.iter().find(|worker| worker.id == worker_id) {
                            // At the hard resource limit, a draining parent with a
                            // live child can otherwise occupy a slot forever. Keep
                            // it intact while capacity remains; under saturation,
                            // close the least-loaded draining parent and retain
                            // ownership until its parent task has actually joined.
                            warn!(
                                outbound_tag,
                                worker_id,
                                active_connections = worker.metrics.active_connections(),
                                worker_cap,
                                "closing least-loaded draining bridge worker to release saturated capacity"
                            );
                        }
                    } else {
                        warn!(outbound_tag, worker_cap, "Reverse bridge worker cap reached with no draining worker available to reap");
                    }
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
    cancel_rx: watch::Receiver<bool>,
    ready_tx: mpsc::Sender<u64>,
    #[cfg(test)] test_metrics: &std::sync::Mutex<Vec<Arc<ReverseBridgeMetrics>>>,
) {
    let metrics = Arc::new(ReverseBridgeMetrics::new());
    #[cfg(test)]
    test_metrics
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(Arc::clone(&metrics));
    let worker_metrics = Arc::clone(&metrics);
    let dial = dial.clone();
    let router = Arc::clone(router);
    let connect_runtime = Arc::clone(connect_runtime);
    let task_id = tasks
        .spawn(async move {
            let result = run_managed_bridge_worker(
                id,
                &dial,
                &router,
                &connect_runtime,
                worker_metrics,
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
    mut cancel_rx: watch::Receiver<bool>,
    ready_tx: mpsc::Sender<u64>,
) -> std::io::Result<()> {
    let (stream, route_env) = tokio::select! {
        _ = wait_for_cancel(&mut cancel_rx) => return Ok(()),
        result = register_reverse_bridge_parent(dial, router, connect_runtime) => result?,
    };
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
                return map_parent_join(joined);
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

fn request_draining_capacity_reap(workers: &[(u64, &ReverseBridgeMetrics)]) -> Option<u64> {
    let (worker_id, metrics) = workers
        .iter()
        .filter(|(_, metrics)| {
            metrics.control_opened()
                && metrics.state() == ControlState::Drain
                && !metrics.is_shutdown_requested()
        })
        .min_by_key(|(_, metrics)| metrics.active_connections())?;
    metrics.request_shutdown();
    Some(*worker_id)
}

#[cfg(test)]
mod pool_tests {
    use super::{
        bridge_pool_needs_worker, request_draining_capacity_reap, should_spawn_bridge_worker,
        MAX_REVERSE_BRIDGE_WORKERS,
    };
    use crate::vless::reverse::control::{ControlState, ReverseBridgeMetrics};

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
    fn saturated_pool_reaps_least_loaded_draining_worker_only() {
        let active = ReverseBridgeMetrics::new();
        active.mark_control_open();
        active.accept_payload(&[0x9a, 0x06, 0x01, 0xaa]).unwrap();
        active.set_active_connections(100);

        let unregistered = ReverseBridgeMetrics::new();
        unregistered.set_active_connections(0);

        let already_closing = draining_worker(1);
        already_closing.request_shutdown();

        let drain_with_four_children = draining_worker(4);
        let drain_with_two_children = draining_worker(2);
        let workers = [
            (1, &active),
            (2, &unregistered),
            (3, &already_closing),
            (4, &drain_with_four_children),
            (5, &drain_with_two_children),
        ];

        assert_eq!(active.state(), ControlState::Active);
        assert_eq!(
            request_draining_capacity_reap(&workers),
            Some(5),
            "keep active, unregistered, and already-closing workers out of the reap set"
        );
        assert!(drain_with_two_children.is_shutdown_requested());
        assert!(!drain_with_four_children.is_shutdown_requested());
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

    fn draining_worker(active_connections: usize) -> ReverseBridgeMetrics {
        let metrics = ReverseBridgeMetrics::new();
        metrics.mark_control_open();
        metrics
            .accept_payload(&[0x08, 0x01, 0x9a, 0x06, 0x01, 0xab])
            .unwrap();
        metrics.set_active_connections(active_connections);
        metrics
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

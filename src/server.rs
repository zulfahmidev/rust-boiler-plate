use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

use anyhow::Context;
use axum::Router;
use tokio::{net::TcpListener, signal, sync::oneshot, time::timeout};

use crate::state::AppState;

const EVICTION_INTERVAL: Duration = Duration::from_secs(60);
const POOL_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Serves until `shutdown` resolves, then fails readiness, waits for load balancers to notice,
/// stops accepting connections, and drains requests in flight.
pub async fn run(
    listener: TcpListener,
    app: Router,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let http = &state.config.http;
    let (stop, stopped) = oneshot::channel::<()>();
    let mut server = tokio::spawn(
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = stopped.await;
        })
        .into_future(),
    );

    tokio::select! {
        result = &mut server => return result?.context("server stopped unexpectedly"),
        () = shutdown => {}
    }

    tracing::info!("shutting down");
    state.ready.store(false, Ordering::Relaxed);
    tokio::time::sleep(http.shutdown_delay).await;
    let _ = stop.send(());
    match timeout(http.drain_timeout, &mut server).await {
        Ok(result) => result??,
        Err(_) => tracing::warn!("drain timeout reached, dropping remaining requests"),
    }
    // Bounded, because a dropped request may still hold a connection.
    let _ = timeout(POOL_CLOSE_TIMEOUT, state.db.close()).await;
    tracing::info!("shutdown complete");
    Ok(())
}

pub async fn evict_rate_limits(state: AppState) {
    let mut interval = tokio::time::interval(EVICTION_INTERVAL);
    loop {
        interval.tick().await;
        state.auth_limiter.evict_stale();
    }
}

/// Listens for Ctrl-C and SIGTERM. Registered up front, so a failure stops startup.
pub fn shutdown_signal() -> anyhow::Result<impl Future<Output = ()> + Send + 'static> {
    use signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt()).context("could not listen for SIGINT")?;
    let mut terminate = signal(SignalKind::terminate()).context("could not listen for SIGTERM")?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

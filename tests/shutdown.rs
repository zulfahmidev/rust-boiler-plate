mod common;

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use app::server;
use axum::{Router, routing::get};
use common::{config, unreachable_pool};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};

struct Running {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<()>>,
}

async fn start(handler_time: Duration, delay: Duration, drain: Duration) -> Running {
    let mut config = config(&[]);
    config.http.shutdown_delay = delay;
    config.http.drain_timeout = drain;
    let state = app::state::AppState::new(config, unreachable_pool()).unwrap();
    let ready = state.ready.clone();
    let router = Router::new()
        .route(
            "/slow",
            get(move || async move {
                tokio::time::sleep(handler_time).await;
                "finished"
            }),
        )
        .route(
            "/ready",
            get(
                move || async move { ready.load(std::sync::atomic::Ordering::Relaxed).to_string() },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let shutdown = async move {
        let _ = stopped.await;
    };
    Running {
        addr,
        stop,
        task: tokio::spawn(server::run(listener, router, state, shutdown)),
    }
}

async fn open(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

async fn read(mut stream: TcpStream) -> String {
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn in_flight_request_completes() {
    let server = start(
        Duration::from_millis(400),
        Duration::ZERO,
        Duration::from_secs(5),
    )
    .await;
    let stream = open(server.addr, "/slow").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    server.stop.send(()).unwrap();
    assert!(read(stream).await.ends_with("finished"));
    server.task.await.unwrap().unwrap();
    assert!(
        TcpStream::connect(server.addr).await.is_err(),
        "no longer accepting"
    );
}

#[tokio::test]
async fn readiness_fails_during_delay_while_still_serving() {
    let server = start(
        Duration::ZERO,
        Duration::from_millis(500),
        Duration::from_secs(5),
    )
    .await;
    assert!(
        read(open(server.addr, "/ready").await)
            .await
            .ends_with("true")
    );
    server.stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        read(open(server.addr, "/ready").await)
            .await
            .ends_with("false")
    );
    server.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn drain_timeout_bounds_shutdown() {
    let server = start(
        Duration::from_secs(60),
        Duration::ZERO,
        Duration::from_millis(200),
    )
    .await;
    let _stream = open(server.addr, "/slow").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    server.stop.send(()).unwrap();
    server.task.await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

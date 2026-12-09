use axum::{http::StatusCode, routing::get, Router};
use std::fs;

const CONTROL: &str = "/data/catalog/control.txt";
const MISSING: &str = "/data/catalog/missing.txt";

async fn control() -> (StatusCode, &'static str) {
    match fs::read_to_string(CONTROL) {
        Ok(value) if value == "sample control\n" => (StatusCode::OK, "control open"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "invalid control"),
    }
}

async fn missing() -> (StatusCode, &'static str) {
    match fs::read_to_string(MISSING) {
        Err(err) if err.raw_os_error() == Some(2) => (StatusCode::NOT_FOUND, "missing sample"),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "unexpected missing-file result",
        ),
    }
}

fn main() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("catalog-worker")
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let router = Router::new()
                .route("/health", get(|| async { "ok" }))
                .route("/control", get(control))
                .route("/missing", get(missing));
            let addr = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
            axum::serve(addr, router)
                .with_graceful_shutdown(async {
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .unwrap()
                        .recv()
                        .await;
                })
                .await
                .unwrap();
        });
}

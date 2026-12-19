use axum::{http::StatusCode, routing::get, Json, Router};
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, fs, process::Command};
use tokio_postgres::NoTls;

const FILE_OPEN_CONTROL: &str = "/data/file-open-control.txt";
const FILE_OPEN_CONTROL_CONTENT: &str = "fixture-file-open-control\n";
const MISSING_FILE: &str = "/data/fixture-missing-input.txt";
// The image makes this file readable only through a supplementary group of
// the application's account.
const GROUP_FILE: &str = "/etc/fixture-group-file.txt";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Exercise the original application thread before Tokio creates workers.
    // Worker/descendant events alone must not make the capture gate pass.
    fs::write("/data/startup-marker.txt", "fixture-startup-marker\n")?;
    fs::write(FILE_OPEN_CONTROL, FILE_OPEN_CONTROL_CONTENT)?;
    tokio::runtime::Builder::new_multi_thread()
        .thread_name("axum-worker")
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let router = Router::new()
        .route("/health", get(|| async { Json(json!({"ok": true})) }))
        .route("/identity", get(identity))
        .route("/missing-file", get(missing_file))
        .route("/exercise", get(exercise));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    println!("fixture-listening pid={}", std::process::id());
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown())
        .await?;
    println!("fixture-shutdown-complete");
    Ok(())
}

async fn missing_file() -> (StatusCode, Json<Value>) {
    // This scenario only reads synthetic files. In particular, it never opens
    // a database connection or changes data to manufacture the failure.
    if !matches!(fs::read_to_string(FILE_OPEN_CONTROL), Ok(content) if content == FILE_OPEN_CONTROL_CONTENT)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "fixture_control_read_failed"})),
        );
    }
    match fs::read_to_string(MISSING_FILE) {
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "fixture_missing_file",
                "path": MISSING_FILE,
                "errno": error.raw_os_error(),
                "control_read": true,
            })),
        ),
        // The smoke test requires 500/ENOENT; an accidentally created file
        // must fail that test instead of silently pretending it is absent.
        Ok(_) => (
            StatusCode::OK,
            Json(json!({"error": "fixture_missing_file_unexpectedly_exists"})),
        ),
    }
}

async fn identity() -> Result<Json<Value>, (StatusCode, String)> {
    let status = fs::read_to_string("/proc/self/status").map_err(internal_error)?;
    let fields: BTreeMap<&str, &str> = status
        .lines()
        .filter_map(|line| line.split_once(':').map(|(key, value)| (key, value.trim())))
        .collect();
    // Whether the launcher kept the application's own identity: the variables
    // that describe an account, and a read that needs a supplementary group.
    let environment: BTreeMap<&str, Option<String>> = ["HOME", "USER", "LOGNAME"]
        .into_iter()
        .map(|name| (name, env::var(name).ok()))
        .collect();
    // Whether the application can open its error output again by name, which
    // is how a server logs that is told to write to /dev/stderr. The runtime
    // made that output as root, outside the container.
    let error_output_by_name = match fs::OpenOptions::new().write(true).open("/dev/stderr") {
        Ok(_) => Value::Bool(true),
        Err(error) => Value::String(error.to_string()),
    };
    // The limit on locked memory that the application runs with, soft and
    // hard. The collector lifts its own before it starts the application,
    // which must still get the one its container was given.
    let limits = fs::read_to_string("/proc/self/limits").map_err(internal_error)?;
    let locked_memory_limit: Vec<&str> = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max locked memory"))
        .map(|values| values.split_whitespace().take(2).collect())
        .unwrap_or_default();
    Ok(Json(json!({
        "pid": std::process::id(),
        "status": fields,
        "environment": environment,
        "group_file": fs::read_to_string(GROUP_FILE).ok(),
        "error_output_by_name": error_output_by_name,
        "locked_memory_limit": locked_memory_limit,
    })))
}

async fn exercise() -> Result<Json<Value>, (StatusCode, String)> {
    let connection_string = env::var("DATABASE_URL").map_err(internal_error)?;
    let (client, connection) = tokio_postgres::connect(&connection_string, NoTls)
        .await
        .map_err(internal_error)?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            eprintln!("fixture database connection: {error}");
        }
    });
    let row = client
        .query_one("SELECT $1::TEXT, 42::INTEGER", &[&"ebpf-alpha-fixture"])
        .await
        .map_err(internal_error)?;
    let database_marker: String = row.get(0);
    let answer: i32 = row.get(1);
    fs::write("/data/route-marker.txt", "fixture-route-marker\n").map_err(internal_error)?;
    let child_status = Command::new("/bin/sh")
        .args([
            "-c",
            "printf 'fixture-descendant-marker\\n' > /data/descendant-marker.txt",
        ])
        .status()
        .map_err(internal_error)?;
    if !child_status.success() {
        return Err(internal_error("fixture descendant failed"));
    }
    println!("fixture-stdout-marker");
    eprintln!("fixture-stderr-marker");
    Ok(Json(
        json!({"database_marker": database_marker, "answer": answer, "file_written": true, "descendant_finished": true}),
    ))
}

async fn shutdown() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("install fixture SIGTERM handler");
    terminate.recv().await;
    fs::write("/data/shutdown-marker.txt", "fixture-graceful-shutdown\n")
        .expect("retain graceful-shutdown marker");
}

fn internal_error(error: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use crate::runtime::{configure_runtime_command, RuntimeProfile};
use crate::{
    current_timestamp_millis, interactive_pty_enabled, EmitMode, TransportMode,
    INTERACTIVE_PTY_ENV_NAME,
};

const COMPOSE_SERVICE: &str = "bpftrace";

pub(crate) struct ComposeRunConfig<'a> {
    pub(crate) compose_file: &'a Path,
    pub(crate) runtime_override_file: Option<&'a Path>,
    pub(crate) project_dir: &'a Path,
    pub(crate) runtime_profile: RuntimeProfile,
    pub(crate) transport_mode: TransportMode,
    pub(crate) emit_mode: EmitMode,
    pub(crate) extra_env: &'a [(String, String)],
    pub(crate) probe_file: Option<&'a str>,
    pub(crate) perf_events: Option<&'a str>,
    pub(crate) wrapped_command: &'a [String],
}

fn compose_command(
    compose_file: &Path,
    runtime_override_file: Option<&Path>,
    project_dir: &Path,
) -> Command {
    let mut command = Command::new("docker");
    command.arg("compose").arg("-f").arg(compose_file);

    if let Some(runtime_override_file) = runtime_override_file {
        command.arg("-f").arg(runtime_override_file);
    }

    command.env("PROJECT_DIR", project_dir);
    command
}

/// The image is built in a step of its own. `docker compose run --build` exits
/// 1 when Docker is not running or the build fails, just as a traced command
/// can, so its status could not say which of the two failed.
pub(crate) fn build_image_command(
    compose_file: &Path,
    runtime_override_file: Option<&Path>,
    project_dir: &Path,
) -> Command {
    let mut command = compose_command(compose_file, runtime_override_file, project_dir);
    command.arg("build").arg(COMPOSE_SERVICE);
    command
}

/// Names the one container that this process runs, so that it can be removed.
/// Several machines can share a Docker host, so a process ID is not enough.
pub(crate) fn container_name() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        let (pid, now) = (std::process::id(), current_timestamp_millis());
        format!("ebpf-tracker-{pid}-{now}")
    })
}

pub(crate) fn build_compose_command(config: ComposeRunConfig<'_>) -> Command {
    let mut command = compose_command(
        config.compose_file,
        config.runtime_override_file,
        config.project_dir,
    );

    command.args(["run", "--rm", "--name", container_name()]);
    command.arg("-e").arg(format!(
        "EBPF_TRACKER_TRANSPORT={}",
        config.transport_mode.as_str()
    ));
    command
        .arg("-e")
        .arg(format!("EBPF_TRACKER_EMIT={}", config.emit_mode.as_str()));
    configure_runtime_command(&mut command, config.project_dir, config.runtime_profile);

    if let Some(probe_file) = config.probe_file {
        command
            .arg("-e")
            .arg(format!("EBPF_TRACKER_PROBE={probe_file}"));
    }

    if let Some(perf_events) = config.perf_events {
        command
            .arg("-e")
            .arg(format!("EBPF_TRACKER_PERF_EVENTS={perf_events}"));
    }

    if interactive_pty_enabled() {
        command
            .arg("-e")
            .arg(format!("{INTERACTIVE_PTY_ENV_NAME}=1"));
    }

    for (key, value) in config.extra_env {
        command.arg("-e").arg(format!("{key}={value}"));
    }

    command.arg(COMPOSE_SERVICE).args(config.wrapped_command);

    command
}

#[cfg(test)]
mod tests {
    use super::{build_compose_command, container_name, ComposeRunConfig};
    use crate::{
        runtime::{container_cargo_home_dir, container_cargo_target_dir, RuntimeProfile},
        EmitMode, TransportMode,
    };
    use std::path::Path;

    #[test]
    fn compose_run_config_builds_explicit_command_shape() {
        let extra_env = vec![("DEMO".to_string(), "1".to_string())];
        let wrapped_command = vec!["cargo".to_string(), "run".to_string()];
        let command = build_compose_command(ComposeRunConfig {
            compose_file: Path::new("/tmp/docker-compose.yml"),
            runtime_override_file: Some(Path::new("/tmp/docker-compose.override.yml")),
            project_dir: Path::new("/workspace/demo"),
            runtime_profile: RuntimeProfile::Rust,
            transport_mode: TransportMode::Bpftrace,
            emit_mode: EmitMode::Jsonl,
            extra_env: &extra_env,
            probe_file: Some("/probes/custom.bt"),
            perf_events: None,
            wrapped_command: &wrapped_command,
        });

        assert_eq!(command.get_program().to_string_lossy(), "docker");
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            vec![
                "compose".to_string(),
                "-f".to_string(),
                "/tmp/docker-compose.yml".to_string(),
                "-f".to_string(),
                "/tmp/docker-compose.override.yml".to_string(),
                "run".to_string(),
                "--rm".to_string(),
                "--name".to_string(),
                container_name().to_string(),
                "-e".to_string(),
                "EBPF_TRACKER_TRANSPORT=bpftrace".to_string(),
                "-e".to_string(),
                "EBPF_TRACKER_EMIT=jsonl".to_string(),
                "-e".to_string(),
                format!(
                    "CARGO_HOME={}",
                    container_cargo_home_dir(Path::new("/workspace/demo"))
                ),
                "-e".to_string(),
                format!(
                    "CARGO_TARGET_DIR={}",
                    container_cargo_target_dir(Path::new("/workspace/demo"))
                ),
                "-e".to_string(),
                "EBPF_TRACKER_PROBE=/probes/custom.bt".to_string(),
                "-e".to_string(),
                "DEMO=1".to_string(),
                "bpftrace".to_string(),
                "cargo".to_string(),
                "run".to_string(),
            ]
        );
    }
}

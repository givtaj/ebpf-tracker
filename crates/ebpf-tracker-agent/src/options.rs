use std::path::PathBuf;

#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Options {
    pub app_user: String,
    pub output: Output,
    pub shutdown_timeout: u64,
    pub command: Vec<String>,
}

/// Where the capture goes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Output {
    /// A new file at exactly this path. An existing file is refused.
    File(PathBuf),
    /// A new file in this directory, named for the run by the agent, so a
    /// restart never meets the capture of the run before it.
    Directory(PathBuf),
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Help,
    Version,
    Run(Options),
}

pub(crate) fn parse(args: Vec<String>) -> Result<Outcome, String> {
    let mut app_user = None;
    let mut output = None;
    let mut shutdown_timeout = 10;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--help" | "-h" => return Ok(Outcome::Help),
            "--version" | "-V" => return Ok(Outcome::Version),
            "--" => {
                index += 1;
                break;
            }
            option @ ("--app-user" | "--output" | "--output-dir" | "--shutdown-timeout") => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| format!("missing value for {option}"))?;
                match option {
                    "--app-user" => app_user = Some(value.clone()),
                    "--output" | "--output-dir" => {
                        if output.is_some() {
                            return Err("give --output or --output-dir once, not both".into());
                        }
                        let path = PathBuf::from(value);
                        output = Some(if option == "--output" {
                            Output::File(path)
                        } else {
                            Output::Directory(path)
                        });
                    }
                    _ => {
                        shutdown_timeout = value
                            .parse::<u64>()
                            .ok()
                            .filter(|seconds| (1..=300).contains(seconds))
                            .ok_or("--shutdown-timeout must be between 1 and 300 seconds")?;
                    }
                }
                index += 2;
            }
            _ => {
                return Err("expected an agent option or -- before the application command".into())
            }
        }
    }
    let command = args[index..].to_vec();
    if command.is_empty() {
        return Err("missing application command after --".into());
    }
    Ok(Outcome::Run(Options {
        app_user: app_user.ok_or("--app-user is required")?,
        output: output.ok_or("--output or --output-dir is required")?,
        shutdown_timeout,
        command,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(value: &[&str]) -> Vec<String> {
        value.iter().map(|v| (*v).into()).collect()
    }
    #[test]
    fn explicit_boundary_preserves_every_application_argument() {
        let Outcome::Run(options) = parse(args(&[
            "--app-user",
            "roots",
            "--output",
            "/traces/run.jsonl",
            "--",
            "/app/api",
            "--version",
            "two words",
            "$(false)",
        ]))
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            options.command,
            args(&["/app/api", "--version", "two words", "$(false)"])
        );
        assert_eq!(options.shutdown_timeout, 10);
        assert_eq!(options.output, Output::File("/traces/run.jsonl".into()));
    }
    #[test]
    fn a_capture_goes_to_one_named_file_or_into_one_directory() {
        let parse_output = |output: &[&str]| {
            let mut input = args(&["--app-user", "roots"]);
            input.extend(args(output));
            input.extend(args(&["--", "true"]));
            parse(input).map(|outcome| match outcome {
                Outcome::Run(options) => options.output,
                _ => panic!(),
            })
        };
        assert_eq!(
            parse_output(&["--output-dir", "/traces"]).unwrap(),
            Output::Directory("/traces".into())
        );
        assert!(parse_output(&[]).is_err());
        assert!(parse_output(&["--output-dir"]).is_err());
        for both in [
            ["--output", "a", "--output-dir", "b"],
            ["--output-dir", "b", "--output", "a"],
            ["--output", "a", "--output", "b"],
            ["--output-dir", "a", "--output-dir", "b"],
        ] {
            assert!(parse_output(&both).is_err());
        }
    }
    #[test]
    fn missing_required_arguments_and_invalid_timeout_are_rejected() {
        for input in [
            vec![],
            args(&["--", "true"]),
            args(&["--app-user", "roots", "--output", "a", "true"]),
            args(&[
                "--app-user",
                "roots",
                "--output",
                "a",
                "--shutdown-timeout",
                "0",
                "--",
                "true",
            ]),
        ] {
            assert!(parse(input).is_err());
        }
    }
    #[test]
    fn discovery_does_not_require_a_workload() {
        assert!(matches!(parse(args(&["--help"])), Ok(Outcome::Help)));
        assert!(matches!(parse(args(&["-V"])), Ok(Outcome::Version)));
    }
}

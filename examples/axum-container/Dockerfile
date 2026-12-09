FROM rust:1.96-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
COPY runtime.deb /tmp/runtime.deb
# The application's account is in a second group, and one file is readable
# only through it: the application must keep the groups of its own account.
RUN apt-get update \
    && apt-get install -y --no-install-recommends /tmp/runtime.deb \
    && rm -rf /var/lib/apt/lists/* /tmp/runtime.deb \
    && groupadd --gid 10001 roots \
    && groupadd --gid 10002 fixture-readers \
    && useradd --uid 10001 --gid 10001 --groups fixture-readers --no-create-home --shell /usr/sbin/nologin roots \
    && mkdir -p /data /traces \
    && chown roots:roots /data \
    && printf 'fixture-group-file\n' > /etc/fixture-group-file.txt \
    && chown root:fixture-readers /etc/fixture-group-file.txt \
    && chmod 0640 /etc/fixture-group-file.txt
COPY --from=builder /build/target/release/axum-container-fixture /usr/local/bin/axum-fixture
# Thread behaviour for scripts/test-agent-capture.sh; the API never runs it.
COPY --from=builder /build/target/release/thread-cases /usr/local/bin/thread-cases
WORKDIR /data
# The tracer starts as root. It drops all app credentials/capabilities before exec.
ENTRYPOINT ["/usr/bin/ebpf-tracker-agent", "--app-user", "roots", "--output", "/traces/events.jsonl", "--"]
CMD ["/usr/local/bin/axum-fixture"]

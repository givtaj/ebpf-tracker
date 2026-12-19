# syntax=docker/dockerfile:1.6@sha256:ac85f380a63b13dfcefa89046420e1781752bab202122f8f50032edf31be0021
FROM docker.io/library/rust:1.96-bookworm@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/main.rs ./src/main.rs
RUN test "$(dpkg --print-architecture)" = amd64 && cargo build --release --locked

FROM docker.io/library/debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY debian.sources /etc/apt/sources.list.d/debian.sources
ADD --checksum=sha256:e549528eaf2e2976a7e152043ccc8fb6a7b247011509c69eefea1dbcb2f7ca95 \
    https://github.com/givtaj/ebpf-tracker/releases/download/v0.2.0-alpha.5/ebpf-tracker-runtime_0.2.0-alpha.5_amd64.deb /tmp/runtime.deb
RUN test "$(dpkg --print-architecture)" = amd64 \
    && apt-get update \
    && apt-get install -y --no-install-recommends /tmp/runtime.deb bpftrace=0.17.0-1 \
    && test "$(dpkg-query -W -f='${Version}' ebpf-tracker-runtime)" = '0.2.0~alpha.5' \
    && rm -rf /var/lib/apt/lists/* /tmp/runtime.deb \
    && groupadd --gid 10001 catalog \
    && useradd --uid 10001 --gid catalog --no-create-home --shell /usr/sbin/nologin catalog \
    && mkdir -p /data/catalog /traces
COPY --from=build /build/target/release/catalog-guide /usr/local/bin/catalog-guide
COPY fixtures/control.txt /data/catalog/control.txt
RUN test ! -e /data/catalog/missing.txt
WORKDIR /data/catalog
EXPOSE 8080
ENTRYPOINT ["/usr/bin/ebpf-tracker-agent", "--app-user", "catalog", "--output", "/traces/events.jsonl", "--shutdown-timeout", "8", "--"]
CMD ["/usr/bin/timeout", "--foreground", "--kill-after=5s", "75s", "/usr/local/bin/catalog-guide"]

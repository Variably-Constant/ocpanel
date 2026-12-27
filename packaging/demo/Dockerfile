# ocpanel's public demo: `ocpanel demo-server`, which gives each visitor an
# instance of their own over sample data, behind a TLS proxy. No release
# publishes this image. Build it from the repository's top folder:
#
#   podman build -f packaging/demo/Dockerfile -t ocpanel-demo .
#
# packaging/demo/README.md lists its settings and what the proxy must do.
FROM docker.io/library/rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY assets assets
COPY data data
COPY src src
COPY templates templates
RUN rustup target add x86_64-unknown-linux-musl \
    && cargo build --locked --profile demo --target x86_64-unknown-linux-musl \
    && install -D -m 0755 target/x86_64-unknown-linux-musl/demo/ocpanel /out/ocpanel

FROM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN adduser -D -H -s /sbin/nologin demo
COPY --from=build /out/ocpanel /usr/local/bin/ocpanel
# The demo runs as ocpanel on a plain host, so its pages name no image.
ENV OCPANEL_DEV_HOST=1
USER demo
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/ocpanel", "demo-server"]

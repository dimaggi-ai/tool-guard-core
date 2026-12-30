FROM rust:1.101.0-alpine AS build
RUN apk add --no-cache build-base cmake perl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY policies/coding_agent_shell.yaml policies/
COPY engine/include/ engine/include/
COPY engine/src/ engine/src/
ENV CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_BUILD_JOBS=4
RUN cargo build --locked --release && mkdir /out && \
    cp target/release/tg target/release/tg-hook target/release/tg-proxy target/release/llm-classify /out/

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="tool-guard-core"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/dimaggi-ai/tool-guard-core"
COPY --from=build /out/ /usr/local/bin/
USER nonroot:nonroot
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/tg-proxy"]
CMD ["-listen=:9090"]

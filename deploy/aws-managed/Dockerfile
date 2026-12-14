FROM public.ecr.aws/lambda/provided:al2023 AS builder

RUN dnf install -y cmake curl gcc gcc-c++ make perl zip && dnf clean all
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
ENV PATH=/usr/local/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.95.0

WORKDIR /witness
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release --bin witness-managed \
    && mkdir -p /out/bootstrap \
    && cp target/release/witness-managed /out/bootstrap/bootstrap \
    && chmod 0755 /out/bootstrap/bootstrap \
    && cd /out/bootstrap \
    && zip -q -9 /out/witness-managed.zip bootstrap

FROM scratch AS package
COPY --from=builder /out/witness-managed.zip /

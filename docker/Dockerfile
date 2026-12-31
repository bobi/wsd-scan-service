FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev cmake make
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release -p wsd-scan-service

FROM alpine:3.25.1
ARG USER_ID=1000
ARG GROUP_ID=1000
ARG USER_NAME=wsdscan

RUN apk add --no-cache \
    ca-certificates \
    gphoto2 \
    sane-backends \
    imagemagick \
    bash \
    shadow

RUN groupadd -g ${GROUP_ID} -o ${USER_NAME} && useradd -m -u ${USER_ID} -g ${GROUP_ID} -o -s /bin/bash ${USER_NAME}

WORKDIR /app

COPY --chown=${USER_ID}:${GROUP_ID} --from=build /src/target/release/wsd-scan-service /app/wsd-scan-service
COPY --chown=${USER_ID}:${GROUP_ID} scripts /app/scripts

VOLUME ["/app/scans"]

ENTRYPOINT ["sh", "-c", "umask 0002 && exec /app/wsd-scan-service \"$@\"", "--"]

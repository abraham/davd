# Debian's litmus package omits the `largefile` suite, so build the pinned
# upstream release (TESTING.md §4.1).
FROM debian:bookworm-slim AS build

ARG LITMUS_VERSION=0.18
ARG LITMUS_SHA256=efb3a1b91472760f66f2fcb4ca2b58af19c024fb0263ca725f1f1b44182fd8ca

RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential ca-certificates curl libexpat1-dev libssl-dev pkg-config zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

RUN curl -fsSLo /tmp/litmus.tar.gz "https://notroj.github.io/litmus/litmus-${LITMUS_VERSION}.tar.gz" && \
    echo "${LITMUS_SHA256}  /tmp/litmus.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/litmus.tar.gz -C /tmp && \
    cd "/tmp/litmus-${LITMUS_VERSION}" && \
    ./configure --prefix=/usr/local --with-ssl=openssl && \
    make -j"$(nproc)" && \
    make install && \
    test -x /usr/local/libexec/litmus/largefile

FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl libexpat1 libssl3 zlib1g && \
    rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/ /usr/local/
COPY run.sh /usr/local/bin/run-litmus.sh
RUN chmod +x /usr/local/bin/run-litmus.sh

ENTRYPOINT ["/usr/local/bin/run-litmus.sh"]

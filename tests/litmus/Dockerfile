FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends litmus curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY run.sh /usr/local/bin/run-litmus.sh
RUN chmod +x /usr/local/bin/run-litmus.sh

ENTRYPOINT ["/usr/local/bin/run-litmus.sh"]

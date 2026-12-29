# Writes the log lines of a scenario and checks what became of them.

FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl jq \
    && rm -rf /var/lib/apt/lists/*

COPY *.sh /e2e/
ENTRYPOINT ["bash"]

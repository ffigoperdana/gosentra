# Runs the checks against the spike API.

FROM debian:12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl jq \
    && rm -rf /var/lib/apt/lists/*

COPY run.sh /run.sh
ENTRYPOINT ["bash", "/run.sh"]

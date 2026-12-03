FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

ARG DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/cmss
COPY bench/live555/apt-packages.lock /tmp/cmss-apt-packages.lock
RUN apt-get update && \
    apt-get install -y --no-install-recommends $(cat /tmp/cmss-apt-packages.lock) && \
    rm -rf /var/lib/apt/lists/*

COPY Makefile ./
COPY src/ src/
COPY tests/instrumentation/ tests/instrumentation/
RUN make -j2 PROFILE=release all test-fuzz llvm

COPY bench/__init__.py bench/__init__.py
COPY bench/common/ bench/common/
COPY bench/live555/ bench/live555/
RUN python3 bench/live555/scripts/build.py --output /opt/live555-builds --cmss-bin /opt/cmss/target/release && \
    python3 -m bench.common.provenance live555 /opt/cmss-metadata/build.json

ARG CMSS_CONTEXT_SHA256
LABEL org.cmss.context-sha256=${CMSS_CONTEXT_SHA256}
ENV PATH="/opt/cmss/target/release:${PATH}" \
    AFL_PATH="/opt/cmss/target/release/lib/afl" \
    PYTHONPATH="/opt/cmss" \
    LANG="C.UTF-8"

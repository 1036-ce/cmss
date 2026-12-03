FROM ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

ARG DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/cmss
COPY bench/forked-daapd/apt-packages.lock /tmp/cmss-apt-packages.lock
RUN apt-get update && \
    apt-get install -y --no-install-recommends $(cat /tmp/cmss-apt-packages.lock) && \
    rm -rf /var/lib/apt/lists/*

COPY Makefile ./
COPY src/ src/
COPY tests/instrumentation/ tests/instrumentation/
RUN make -j2 PROFILE=release all test-fuzz llvm

COPY bench/__init__.py bench/__init__.py
COPY bench/common/ bench/common/
COPY bench/forked-daapd/ bench/forked-daapd/
RUN mkdir -p /opt/cmss-state && \
    (id ubuntu || useradd -m -u 1100 ubuntu) && \
    usermod -d /opt/cmss-state/ftpshare -p "$(openssl passwd -6 -salt cmss ubuntu)" ubuntu && \
    useradd -M -d /opt/cmss-state/ftpshare -p "$(openssl passwd -6 -salt cmss fuzzing)" fuzzing && \
    (id ftp || useradd -M -d /opt/cmss-state/ftpshare ftp)
RUN python3 -m bench.common.build_target forked-daapd && \
    python3 -m bench.common.provenance forked-daapd /opt/cmss-metadata/build.json

ARG CMSS_CONTEXT_SHA256
LABEL org.cmss.context-sha256=${CMSS_CONTEXT_SHA256}
ENV PATH="/opt/cmss/target/release:${PATH}" \
    AFL_PATH="/opt/cmss/target/release/lib/afl" \
    PYTHONPATH="/opt/cmss" \
    LANG="C.UTF-8"

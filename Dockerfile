FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends make gcc-13 g++-13 clang-18 llvm-18-dev python3 libssl-dev graphviz-dev libcap-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/cmss
COPY . .
RUN make -j2 release && make PROFILE=release libs llvm
ENV PATH="/opt/cmss/target/release:${PATH}"
ENV AFL_PATH="/opt/cmss/target/release/lib/afl"

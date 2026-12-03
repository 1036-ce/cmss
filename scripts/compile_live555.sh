#!/bin/bash

export AFLNET="$(cd "$(dirname "$0")/.." && pwd)"
export WORKDIR="$(dirname "$(pwd)")"
export PATH="$AFLNET/target/release:$PATH"
export AFL_PATH="$AFLNET/target/release/lib/afl"

LLVM_MODE_DIR="$AFLNET"/src/instrumentation/llvm_mode
LIVE555="$WORKDIR"/live555
LIVE555_TESTPROGS="$LIVE555"/testProgs


cd "$AFLNET"
make PROFILE=release all
cd "$LLVM_MODE_DIR"
make PROFILE=release

rm -rf "$LIVE555"
cd "$WORKDIR"
git clone https://github.com/rgaufman/live555.git "$LIVE555"

cd "$LIVE555"
git checkout ceeb4f4
patch -p1 < "$AFLNET"/tutorials/live555/ceeb4f4.patch
./genMakefiles linux
make clean all

cp "${LIVE555}"/testProgs/testOnDemandRTSPServer "${AFLNET}"/runs/legacy-live555

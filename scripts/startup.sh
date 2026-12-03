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
git clone git@github.com:rgaufman/live555.git "$LIVE555"

cd "$LIVE555"
git checkout ceeb4f4
patch -p1 < "$AFLNET"/tutorials/live555/ceeb4f4.patch
./genMakefiles linux
make clean all

cd "$LIVE555_TESTPROGS"

cp "$AFLNET"/tutorials/live555/sample_media_sources/*.* ./

sudo sh -c "echo core >/proc/sys/kernel/core_pattern"
sudo sh -c "cd /sys/devices/system/cpu && echo performance | tee cpu*/cpufreq/scaling_governor"

echo "$(which afl-fuzz)"

"$AFLNET/target/release/cmss" 1 "$AFLNET/target/release/afl-fuzz" -i "$AFLNET"/tutorials/live555/in-rtsp \
-N tcp://127.0.0.1/8554 \
-x "$AFLNET"/tutorials/live555/rtsp.dict \
-P RTSP -D 10000 ./testOnDemandRTSPServer 8554

# CMSS: source-only tree; all generated files belong under target/.
.DEFAULT_GOAL := all
PROFILE ?= debug
ifeq ($(filter $(PROFILE),debug release),)
$(error PROFILE must be debug or release)
endif
ifeq ($(origin CC),default)
CC := gcc-13
endif
ifeq ($(origin CXX),default)
CXX := g++-13
endif
PREFIX ?= /usr/local
OUT := target/$(PROFILE)
OBJ := $(OUT)/obj
LIB := $(OUT)/lib/afl
CPPFLAGS += -Isrc/common -Isrc/cmss -Isrc/aflnet -Isrc/afl -DAFL_PATH=\"$(PREFIX)/lib/afl\" -DDOC_PATH=\"$(PREFIX)/share/doc/afl\" -DBIN_PATH=\"$(PREFIX)/bin\"
OPT_debug := -O0 -g
OPT_release := -O3 -g -funroll-loops
CFLAGS ?= $(OPT_$(PROFILE))
CFLAGS += -Wall -Wno-pointer-sign -Wno-unused-result
CXXFLAGS ?= $(OPT_$(PROFILE))
CXXFLAGS += -std=c++17
LDLIBS := -ldl -lgvc -lcgraph -lm -lcap
COMMON_NAMES := args message ipc pending ring_buffer shm_info msg_queue shared_data log seed_info cvg_map
COMMON := $(addprefix $(OBJ)/src/cmss/,$(addsuffix .o,$(COMMON_NAMES)))
NET := $(OBJ)/src/aflnet/aflnet.o
SLAVE := $(OBJ)/src/cmss/slave.o
SUPERVISOR := $(OBJ)/src/cmss/supervisor.o
TOOLS := afl-gcc afl-fuzz afl-replay aflnet-replay afl-showmap afl-tmin afl-gotcpu afl-analyze afl-as cmss cmss-launch validate_cvgmap
SCRIPTS := afl-plot afl-cmin afl-whatsup
BINS := $(addprefix $(OUT)/,$(TOOLS) $(SCRIPTS))
FUZZ_OBJ := $(patsubst %.c,$(OBJ)/%.o,$(wildcard src/afl/fuzz/*.c))
.PHONY: test-target-ready-e2e
test-target-ready-e2e: $(OUT)/cmss $(OUT)/cmss-launch $(OUT)/afl-fuzz $(OUT)/checks/ready-server
	python3 tests/e2e/test_target_ready.py --binaries $(OUT) $(READY_ARGS)
$(OUT)/checks/ready-delay.o: tests/instrumentation/ready-delay.c $(OBJ)/config
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@
.PHONY: ready-llvm
ready-llvm: $(OUT)/afl-showmap aliases
	$(MAKE) -C src/instrumentation/llvm_mode PROFILE=$(PROFILE)
$(OUT)/checks/ready-server: tests/instrumentation/ready-server.c $(OUT)/checks/ready-delay.o ready-llvm
	AFL_CC=clang-18 AFL_PATH=$(abspath $(LIB)) AFL_QUIET=1 $(OUT)/afl-clang-fast -O2 -g $< $(OUT)/checks/ready-delay.o -Wl,--wrap=main -o $@
.PHONY: all release debug clean distclean e2e test_build llvm libs qemu install FORCE $(TOOLS)
all: $(BINS) aliases test_build

.PHONY: test-fuzz
test-fuzz: $(OUT)/checks/test-fuzz-modules $(OUT)/checks/test-cvg-race $(OUT)/checks/test-cvg-finalize test-seed-sync test-master-seeds test-ipc test-task-resources test-network-isolation test-bounds-metrics test-target-ready
	$(OUT)/checks/test-fuzz-modules $(OUT)/checks
	$(OUT)/checks/test-cvg-race
	$(OUT)/checks/test-cvg-finalize
.PHONY: test-target-ready
test-target-ready: $(OUT)/checks/test-target-ready
	$<
$(OUT)/checks/test-target-ready: tests/instrumentation/test-target-ready.c $(OBJ)/src/afl/fuzz/readiness.o
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ -Wl,--wrap=fopen -Wl,--wrap=readlink -Wl,--wrap=recvmsg
.PHONY: test-bounds-metrics
test-bounds-metrics: $(OUT)/checks/test-bounds-metrics $(OUT)/cmss $(OUT)/checks/shutdown-client
	$< $(abspath $(OUT)) $(OUT)/checks
$(OUT)/checks/test-bounds-metrics: tests/instrumentation/test-bounds-metrics.cpp $(OBJ)/src/cmss/master.o $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -lcrypto -pthread
.PHONY: test-observability-e2e
test-observability-e2e: $(OUT)/cmss $(OUT)/cmss-launch $(OUT)/checks/shutdown-client $(OUT)/checks/sync-fuzzer $(OUT)/checks/sync-ipc $(OUT)/checks/rtsp-endpoint-server
	python3 tests/e2e/test_observability_e2e.py --binaries $(OUT) $(OBS_ARGS)
.PHONY: test-network-isolation
test-network-isolation: $(OUT)/checks/test-network-isolation $(OUT)/cmss-launch $(OUT)/checks/launch-state-race.so
	$< $(abspath $(OUT)) $(OUT)/checks
$(OUT)/checks/launch-state-race.so: tests/instrumentation/launch-state-race.c $(OBJ)/config
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared -fPIC $< -o $@ -ldl
$(OUT)/checks/test-network-isolation: tests/instrumentation/test-network-isolation.cpp $(OBJ)/tests/instrumentation/test-rtsp-adapter.o $(OBJ)/src/cmss/master.o $(OBJ)/src/afl/fuzz/adapter.o $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -lcrypto -pthread
.PHONY: test-network-e2e
test-network-e2e: $(OUT)/cmss $(OUT)/cmss-launch $(OUT)/afl-fuzz $(OUT)/checks/sync-fuzzer $(OUT)/checks/sync-ipc $(OUT)/checks/rtsp-endpoint-server
	python3 tests/e2e/test_network_isolation.py --binaries $(OUT) $(NETWORK_ARGS)
$(OUT)/checks/rtsp-endpoint-server: tests/instrumentation/rtsp-endpoint-server.c $(OUT)/afl-gcc $(OUT)/afl-as aliases
	@mkdir -p $(@D)
	AFL_CC=$(CC) AFL_PATH=$(abspath $(LIB)) AFL_QUIET=1 $(OUT)/afl-gcc -O2 -g $< -o $@
.PHONY: test-seed-sync
.PHONY: test-task-resources
.PHONY: test-supervision
.PHONY: test-process-tree
test-process-tree: $(OUT)/cmss $(OUT)/afl-fuzz $(OUT)/checks/sync-server
	python3 tests/e2e/test_process_tree.py --binaries $(OUT) $(TREE_ARGS)
test-supervision: $(OUT)/cmss $(OUT)/checks/supervision-client $(OUT)/checks/cmss-shutdown-faults
	python3 tests/e2e/test_supervision.py --binaries $(OUT) $(SUPERVISION_ARGS)
$(OUT)/checks/supervision-client: tests/instrumentation/supervision-client.c $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
.PHONY: test-task-isolation
test-task-isolation: $(OUT)/cmss $(OUT)/checks/task-client $(OUT)/checks/test-task-resources
	python3 tests/e2e/test_task_isolation.py --binaries $(OUT) $(TASK_ARGS)
$(OUT)/checks/task-client: tests/instrumentation/task-client.c $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
test-task-resources: $(OUT)/checks/test-task-resources
	$< ownership $(OUT)/checks
	$< headers $(OUT)/checks
	$< archive $(OUT)/checks
	$< outputs $(OUT)/checks
	$< payload-slots $(OUT)/checks
$(OUT)/checks/test-task-resources: tests/instrumentation/test-task-resources.cpp $(OBJ)/src/cmss/master.o $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -lcrypto -pthread
.PHONY: test-ipc-processes
test-ipc-processes: $(OUT)/checks/cmss-ipc $(OUT)/checks/ipc-client
	python3 tests/e2e/test_ipc.py --binaries $(OUT) $(IPC_ARGS)
$(OUT)/checks/cmss-ipc: $(OBJ)/src/cmss/cmss.o $(OBJ)/src/cmss/master.o $(SUPERVISOR) $(COMMON) $(OBJ)/tests/instrumentation/ipc-controller.o
	@mkdir -p $(@D)
	$(CXX) $(LDFLAGS) $^ -o $@ -lcrypto -Wl,--wrap=shared_data_init_sized -Wl,--wrap=ring_buf_push_msg
$(OUT)/checks/ipc-client: tests/instrumentation/ipc-client.c $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
.PHONY: test-ipc
test-ipc: $(OUT)/checks/test-ipc $(OUT)/checks/test-ipc-session
	$(OUT)/checks/test-ipc
	$(OUT)/checks/test-ipc-session saturation $(OUT)/checks
	$(OUT)/checks/test-ipc-session duplicates $(OUT)/checks
	$(OUT)/checks/test-ipc-session mixed $(OUT)/checks
	$(OUT)/checks/test-ipc-session limits $(OUT)/checks
	$(OUT)/checks/test-ipc-session bootstrap $(OUT)/checks
	$(OUT)/checks/test-ipc-session centralized-loop $(OUT)/checks
	$(OUT)/checks/test-ipc-session favor-scheduler $(OUT)/checks
	$(OUT)/checks/test-ipc-session donor-bundle $(OUT)/checks
	$(OUT)/checks/test-ipc-session state-seeds $(OUT)/checks
	$(OUT)/checks/test-ipc-session stale-args $(OUT)/checks
$(OUT)/checks/test-ipc: tests/instrumentation/test-ipc.c $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
$(OUT)/checks/test-ipc-session: tests/instrumentation/test-ipc-session.cpp $(OBJ)/src/cmss/master.o $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -lcrypto -pthread
test-seed-sync: $(OUT)/checks/test-seed-sync $(OUT)/checks/sync-server
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks format
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks context
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks outbound
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks dispatch
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks invalid
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks interrupted-read
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks stop
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks claim-guard
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks partial-cal
	$(OUT)/checks/test-seed-sync $(abspath $(OUT)/checks/sync-server) $(OUT)/checks state-trigger
$(OUT)/checks/test-seed-sync: tests/instrumentation/test-seed-sync.c $(FUZZ_OBJ) $(NET) $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ $(LDLIBS) -Wl,--wrap=read
$(OUT)/checks/sync-server: tests/instrumentation/sync-server.c $(OUT)/afl-gcc $(OUT)/afl-as aliases
	@mkdir -p $(@D)
	AFL_CC=$(CC) AFL_PATH=$(abspath $(LIB)) AFL_QUIET=1 $(OUT)/afl-gcc -O2 -g $< -o $@
.PHONY: test-seed-propagation
test-seed-propagation: $(OUT)/cmss $(OUT)/checks/sync-fuzzer $(OUT)/checks/sync-ipc $(OUT)/checks/sync-server
	python3 tests/e2e/test_seed_sync.py --binaries $(OUT) $(SYNC_ARGS)
$(OUT)/checks/sync-ipc: tests/instrumentation/sync-ipc.c $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ -pthread
$(OUT)/checks/sync-fuzzer: $(OBJ)/src/afl/afl-fuzz.o $(FUZZ_OBJ) $(NET) $(COMMON) $(SLAVE) $(OBJ)/tests/instrumentation/sync-scheduler.o
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS) -Wl,--wrap=fclose -Wl,--wrap=send
$(OUT)/checks/test-fuzz-modules: tests/instrumentation/test-fuzz-modules.c $(FUZZ_OBJ) $(NET) $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $^ -o $@ $(LDLIBS)
.PHONY: test-cvg-race
test-cvg-race: $(OUT)/checks/test-cvg-race
	$<
$(OUT)/checks/test-cvg-race: tests/instrumentation/test-cvg-race.c $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread -Wl,--wrap=cvg_map_fetch_and64
.PHONY: test-cvg-finalize
test-cvg-finalize: $(OUT)/checks/test-cvg-finalize
	$<
$(OUT)/checks/test-cvg-finalize: tests/instrumentation/test-cvg-finalize.c $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
.PHONY: test-master-shutdown
.PHONY: test-master-seeds
SEED_IO_WRAP := $(foreach call,open fstat mmap munmap write close,-Wl,--wrap=$(call))
test-master-seeds: $(OUT)/checks/test-master-seeds
	$< digest
	$< archive-retry $(OUT)/checks
	$< dedup $(OUT)/checks
	$< faults $(OUT)/checks
$(OUT)/checks/test-master-seeds: tests/instrumentation/test-master-seeds.cpp tests/instrumentation/master-seed-io.cpp $(OBJ)/src/cmss/master.o $(COMMON)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -lcrypto $(SEED_IO_WRAP)
$(OUT)/checks/test-master-seeds-asan: tests/instrumentation/test-master-seeds.cpp tests/instrumentation/master-seed-io.cpp src/cmss/master.cpp $(COMMON)
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined $^ -o $@ -lcrypto $(SEED_IO_WRAP)
test-master-shutdown: $(OUT)/cmss $(OUT)/checks/shutdown-client $(OUT)/checks/cmss-shutdown-faults
	python3 tests/e2e/test_master_shutdown.py --binaries $(OUT) $(SHUTDOWN_ARGS)
$(OUT)/checks/shutdown-client: tests/instrumentation/shutdown-client.c $(OBJ)/src/afl/fuzz/cmss_client.o $(COMMON) $(SLAVE)
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $^ -o $@ -pthread
$(OUT)/checks/cmss-shutdown-faults: $(OBJ)/src/cmss/cmss.o $(OBJ)/src/cmss/master.o $(SUPERVISOR) $(COMMON) $(OBJ)/tests/instrumentation/shutdown-syscalls.o
	@mkdir -p $(@D)
	$(CXX) $(LDFLAGS) $^ -o $@ -lcrypto -Wl,--wrap=fork -Wl,--wrap=waitpid -Wl,--wrap=fwrite
.PHONY: test-coverage-scenarios
test-coverage-scenarios: $(OUT)/cmss $(OUT)/afl-fuzz $(OUT)/checks/test-cvg-finalize $(OUT)/checks/cmss-shutdown-faults $(OUT)/checks/afl-fuzz-exit-faults
	python3 tests/e2e/test_coverage_exit.py --binaries $(OUT) --phase all $(COVERAGE_ARGS)
$(OUT)/checks/afl-fuzz-exit-faults: $(OBJ)/src/afl/afl-fuzz.o $(FUZZ_OBJ) $(NET) $(COMMON) $(SLAVE) $(OBJ)/tests/instrumentation/coverage-exit-faults.o
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS) -Wl,--wrap=exit -Wl,--wrap=sigaction -Wl,--wrap=fork
release:
	$(MAKE) PROFILE=release all
debug:
	$(MAKE) PROFILE=debug all
$(TOOLS): %: $(OUT)/%
$(OBJ)/config: FORCE
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC)|$(CXX)|$(CPPFLAGS)|$(CFLAGS)|$(CXXFLAGS)|$(LDFLAGS)|$(LDLIBS)' > $@.tmp
	@cmp -s $@.tmp $@ && rm $@.tmp || mv $@.tmp $@
$(OBJ)/%.o: %.c $(OBJ)/config
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@
$(OBJ)/%.o: %.cpp $(OBJ)/config
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@
$(OUT)/cmss: $(OBJ)/src/cmss/cmss.o $(OBJ)/src/cmss/master.o $(SUPERVISOR) $(COMMON)
	$(CXX) $(LDFLAGS) $^ -o $@ -lcrypto
$(OUT)/cmss-launch: $(OBJ)/src/cmss/launch.o
	$(CXX) $(LDFLAGS) $^ -o $@
$(OUT)/afl-fuzz: $(OBJ)/src/afl/afl-fuzz.o $(FUZZ_OBJ) $(NET) $(COMMON) $(SLAVE)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
$(OUT)/afl-replay: $(OBJ)/src/afl/afl-replay.o $(NET)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
$(OUT)/aflnet-replay: $(OBJ)/src/afl/aflnet-replay.o $(NET)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
$(OUT)/validate_cvgmap: $(OBJ)/src/cmss/validate_cvgmap.o
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
SIMPLE := afl-gcc afl-as afl-showmap afl-tmin afl-gotcpu afl-analyze
$(addprefix $(OUT)/,$(SIMPLE)): $(OUT)/%: $(OBJ)/src/afl/%.o
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
$(addprefix $(OUT)/,$(SCRIPTS)): $(OUT)/%: src/afl/scripts/%
	@mkdir -p $(@D)
	cp $< $@
	chmod +x $@
.PHONY: aliases
aliases: $(OUT)/afl-gcc $(OUT)/afl-as
	@mkdir -p $(LIB)
	@for name in afl-g++ afl-clang afl-clang++; do ln -sfn afl-gcc $(OUT)/$$name; done
	ln -sfn ../../afl-as $(LIB)/as
	ln -sfn ../../afl-as $(LIB)/afl-as
test_build: $(OUT)/afl-gcc $(OUT)/afl-as $(OUT)/afl-showmap aliases
	@mkdir -p $(OUT)/checks
	AFL_CC=$(CC) AFL_PATH=$(abspath $(LIB)) AFL_QUIET=1 $(OUT)/afl-gcc $(CPPFLAGS) $(CFLAGS) tests/instrumentation/test-instr.c -o $(OUT)/checks/test-instr
	$(OUT)/afl-showmap -m none -q -o $(OUT)/checks/map0 $(OUT)/checks/test-instr < /dev/null
	echo 1 | $(OUT)/afl-showmap -m none -q -o $(OUT)/checks/map1 $(OUT)/checks/test-instr
	@! cmp -s $(OUT)/checks/map0 $(OUT)/checks/map1
llvm: all
	$(MAKE) -C src/instrumentation/llvm_mode PROFILE=$(PROFILE)
libs:
	$(MAKE) -C src/instrumentation/libdislocator PROFILE=$(PROFILE) CC=$(CC)
	$(MAKE) -C src/instrumentation/libtokencap PROFILE=$(PROFILE) CC=$(CC)
qemu: all
	PROFILE=$(PROFILE) src/instrumentation/qemu_mode/build_qemu_support.sh
e2e:
	python3 tests/e2e/cmss.py $(E2E_ARGS)
.PHONY: bench-list bench-check bench-all bench-test
BENCH_DURATION ?= 60
bench-list:
	python3 cmss_bench.py list
bench-check:
	python3 cmss_bench.py preflight all $(BENCH_ARGS)
bench-all:
	python3 cmss_bench.py bench all $(BENCH_DURATION) $(BENCH_ARGS)
bench-test:
	python3 -m unittest discover -s bench/tests -v
clean:
	rm -rf target/debug target/release
distclean:
	rm -rf target
install: all
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/afl $(DESTDIR)$(PREFIX)/share/doc/afl $(DESTDIR)$(PREFIX)/share/afl
	install -m 755 $(BINS) $(DESTDIR)$(PREFIX)/bin/
	@for name in afl-g++ afl-clang afl-clang++; do ln -sfn afl-gcc $(DESTDIR)$(PREFIX)/bin/$$name; done
	install -m 755 $(OUT)/afl-as $(DESTDIR)$(PREFIX)/lib/afl/
	ln -sfn afl-as $(DESTDIR)$(PREFIX)/lib/afl/as
	@for f in $(LIB)/*.so $(LIB)/*.o; do if [ -f "$$f" ]; then install -m 755 "$$f" $(DESTDIR)$(PREFIX)/lib/afl/; fi; done
	@if [ -f $(OUT)/afl-clang-fast ]; then install -m 755 $(OUT)/afl-clang-fast $(DESTDIR)$(PREFIX)/bin/; ln -sfn afl-clang-fast $(DESTDIR)$(PREFIX)/bin/afl-clang-fast++; fi
	cp -r docs/. $(DESTDIR)$(PREFIX)/share/doc/afl/
	cp -r testcases dictionaries $(DESTDIR)$(PREFIX)/share/afl/
-include $(shell find $(OBJ) -name '*.d' 2>/dev/null)

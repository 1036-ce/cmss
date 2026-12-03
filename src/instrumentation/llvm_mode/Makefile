ROOT := $(abspath ../../..)
PROFILE ?= debug
LLVM_CONFIG ?= llvm-config-18
ifeq ($(origin CC),default)
CC := clang-18
endif
ifeq ($(origin CXX),default)
CXX := clang++-18
endif
OUT := $(ROOT)/target/$(PROFILE)
LIB := $(OUT)/lib/afl
VERSION := $(shell awk '/^\#define VERSION / {gsub(/"/,"",$$3);print $$3}' $(ROOT)/src/common/config.h)
FLAGS := -O3 -g -fPIC -I$(ROOT)/src/common -DVERSION=\"$(VERSION)\" -DAFL_PATH=\"/usr/local/lib/afl\" -DBIN_PATH=\"/usr/local/bin\"
PLUGIN := $(LIB)/afl-llvm-pass.so
ifdef AFL_TRACE_PC
FLAGS += -DUSE_TRACE_PC=1
PLUGIN :=
endif
.PHONY: all clean test_build
all: $(OUT)/afl-clang-fast $(PLUGIN) $(LIB)/afl-llvm-rt.o variants test_build
$(OUT)/afl-clang-fast: afl-clang-fast.c $(wildcard $(ROOT)/src/common/*.h)
	@mkdir -p $(@D)
	$(CC) $(FLAGS) $< -o $@
	ln -sfn afl-clang-fast $(OUT)/afl-clang-fast++
$(LIB)/afl-llvm-pass.so: afl-llvm-pass.so.cc $(wildcard $(ROOT)/src/common/*.h)
	@mkdir -p $(@D)
	$(CXX) `$(LLVM_CONFIG) --cxxflags` $(FLAGS) -shared -fno-rtti -Wl,-znodelete $< -o $@ `$(LLVM_CONFIG) --ldflags`
$(LIB)/afl-llvm-rt.o: afl-llvm-rt.o.c $(wildcard $(ROOT)/src/common/*.h)
	@mkdir -p $(@D)
	$(CC) $(FLAGS) -c $< -o $@
.PHONY: variants
variants: $(LIB)/afl-llvm-rt.o
	@$(CC) $(FLAGS) -m32 -c afl-llvm-rt.o.c -o $(LIB)/afl-llvm-rt-32.o 2>/dev/null || echo 'Optional 32-bit runtime unavailable'
	$(CC) $(FLAGS) -m64 -c afl-llvm-rt.o.c -o $(LIB)/afl-llvm-rt-64.o
test_build: $(OUT)/afl-clang-fast $(PLUGIN) $(LIB)/afl-llvm-rt.o
	@mkdir -p $(OUT)/checks/llvm
	AFL_CC=$(CC) AFL_PATH=$(LIB) $(OUT)/afl-clang-fast $(FLAGS) $(ROOT)/tests/instrumentation/test-instr.c -o $(OUT)/checks/llvm/test-instr
	$(OUT)/afl-showmap -m none -q -o $(OUT)/checks/llvm/map0 $(OUT)/checks/llvm/test-instr < /dev/null
	echo 1 | $(OUT)/afl-showmap -m none -q -o $(OUT)/checks/llvm/map1 $(OUT)/checks/llvm/test-instr
	@! cmp -s $(OUT)/checks/llvm/map0 $(OUT)/checks/llvm/map1
clean:
	rm -f $(OUT)/afl-clang-fast $(OUT)/afl-clang-fast++ $(LIB)/afl-llvm-*

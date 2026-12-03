PREFIX ?= /usr/local
ROOT := $(abspath ../../..)
PROFILE ?= debug
CC ?= cc
OUT := $(ROOT)/target/$(PROFILE)/lib/afl
.PHONY: all clean install
all: $(OUT)/libtokencap.so
$(OUT)/libtokencap.so: libtokencap.so.c $(wildcard $(ROOT)/src/common/*.h)
	@mkdir -p $(@D)
	$(CC) -O3 -g -Wall -I$(ROOT)/src/common -shared -fPIC $< -o $@ $(LDFLAGS)
clean:
	rm -f $(OUT)/libtokencap.so
install: $(OUT)/libtokencap.so
	install -D -m755 $< $(DESTDIR)$(PREFIX)/lib/afl/libtokencap.so

CC       ?= cc
OUT      ?= yl

WARN     := -Wall -Wextra
INCLUDES := -I. -Isrc -Imediator
CFLAGS   ?= -O2
LDFLAGS  ?=

SRCS := \
	src/main.c \
	src/host.c \
	src/mux.c \
	src/client.c \
	src/bundle.c \
	src/control.c \
	src/crypto.c \
	src/aead.c \
	mediator/mediator.c \
	config.c \
	nathole/nathole.c \
	nathole/sigproto.c \
	platform/os.c \
	protocols/amneziawg/awg_params.c

HDRS := $(wildcard *.h src/*.h mediator/*.h nathole/*.h platform/*.h \
                   protocols/amneziawg/*.h)

.PHONY: all clean test
all: $(OUT)

$(OUT): $(SRCS) $(HDRS)
	$(CC) $(WARN) $(INCLUDES) $(CFLAGS) $(SRCS) $(LDFLAGS) -static -o $@

test: tests/sig_selftest.c $(HDRS)
	$(CC) $(WARN) $(INCLUDES) $(CFLAGS) tests/sig_selftest.c src/aead.c src/crypto.c \
	    src/bundle.c mediator/mediator.c nathole/nathole.c nathole/sigproto.c \
	    protocols/amneziawg/awg_params.c $(LDFLAGS) -o sig_selftest
	./sig_selftest

clean:
	rm -f $(OUT) sig_selftest

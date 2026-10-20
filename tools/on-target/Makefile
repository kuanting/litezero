# lz_bench -- LiteZero on-target micro-benchmark (see README.md)
#
# Native build on the board or a workstation:
#     make
# Cross build with the PetaLinux 2022.2 SDK (CC/CFLAGS/LDFLAGS/SIZE/STRIP come
# from the environment-setup script and are honoured as-is):
#     source /opt/petalinux/2022.2/sdk/environment-setup-cortexa72-cortexa53-xilinx-linux
#     make
#
# `CC ?= gcc` would NOT work for CC: GNU make pre-defines CC=cc, so `?=` sees it
# as already set.  Checking the origin keeps the SDK/environment value when
# present and falls back to gcc otherwise.
ifeq ($(origin CC),default)
CC = gcc
endif
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
LDLIBS   = -lcrypto -lm
SIZE    ?= size
STRIP   ?= strip
TARGET   = lz_bench

all: $(TARGET)

$(TARGET): lz_bench.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

# Section sizes (text/data/bss = the real memory footprint of the harness code)
# and the on-disk file size (includes symbols/debug info unless stripped).
size: $(TARGET)
	$(SIZE) $(TARGET)
	@printf '%s: %s bytes on disk\n' $(TARGET) "$$(wc -c < $(TARGET))"

# Strip symbols so binary_bytes reflects a deployable binary.
strip: $(TARGET)
	$(STRIP) $(TARGET)
	@printf '%s: %s bytes on disk (stripped)\n' $(TARGET) "$$(wc -c < $(TARGET))"

clean:
	rm -f $(TARGET) *.o

.PHONY: all clean size strip

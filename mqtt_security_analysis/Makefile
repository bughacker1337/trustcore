# Makefile for MQTT Security PoCs
# 
# Usage:
#   make all      - Build all PoCs
#   make clean    - Remove built binaries
#   make test     - Run basic validation (requires MQTT broker)

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c11
LDFLAGS = 

# Targets
TARGETS = poc_overflow poc_overread poc_publish

.PHONY: all clean test help

all: $(TARGETS)

poc_overflow: poc_integer_overflow.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	@echo "[+] Built $@"

poc_overread: poc_buffer_overread.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	@echo "[+] Built $@"

poc_publish: poc_publish_overflow.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	@echo "[+] Built $@"

clean:
	rm -f $(TARGETS)
	@echo "[+] Cleaned build artifacts"

test: all
	@echo "[*] Running basic validation tests..."
	@echo "[*] Note: These require a running MQTT broker on localhost:1883"
	@echo ""
	@echo "[*] Testing integer overflow PoC..."
	-./poc_overflow 127.0.0.1 1883 || true
	@echo ""
	@echo "[*] Testing buffer overread PoC..."
	-./poc_overread 127.0.0.1 1883 || true
	@echo ""
	@echo "[*] Testing publish overflow PoC..."
	-./poc_publish 127.0.0.1 1883 || true
	@echo ""
	@echo "[+] Test run complete"

help:
	@echo "MQTT Security PoC Build System"
	@echo ""
	@echo "Targets:"
	@echo "  all       - Build all proof-of-concept exploits"
	@echo "  clean     - Remove built binaries"
	@echo "  test      - Run basic validation (requires MQTT broker)"
	@echo "  help      - Show this message"
	@echo ""
	@echo "Individual targets:"
	@echo "  poc_overflow  - Integer overflow exploit"
	@echo "  poc_overread  - Buffer overread exploit"
	@echo "  poc_publish   - PUBLISH overflow exploit"
	@echo ""
	@echo "Example usage:"
	@echo "  make all"
	@echo "  ./poc_overflow 192.168.1.100 1883"

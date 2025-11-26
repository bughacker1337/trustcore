#!/bin/bash
#
# MQTT Security Vulnerability Test Suite
# 
# This script automates testing of discovered vulnerabilities
# against a target MQTT broker.
#
# Usage: ./test_suite.sh <target_ip> <target_port>

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

TARGET_IP="${1:-127.0.0.1}"
TARGET_PORT="${2:-1883}"

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  MQTT Security Test Suite${NC}"
echo -e "${BLUE}  Target: ${TARGET_IP}:${TARGET_PORT}${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""

# Check if PoCs are built
if [ ! -f "poc_overflow" ] || [ ! -f "poc_overread" ] || [ ! -f "poc_publish" ]; then
    echo -e "${YELLOW}[*] Building PoCs...${NC}"
    make all
    echo ""
fi

# Function to run a test
run_test() {
    local poc=$1
    local name=$2
    local description=$3
    
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}Test: ${name}${NC}"
    echo -e "${BLUE}========================================${NC}"
    echo -e "${YELLOW}Description: ${description}${NC}"
    echo ""
    
    echo -e "${YELLOW}[*] Running ${poc}...${NC}"
    
    # Run the PoC and capture output
    if ./${poc} ${TARGET_IP} ${TARGET_PORT}; then
        echo -e "${GREEN}[+] Test completed${NC}"
    else
        echo -e "${RED}[-] Test failed or target crashed${NC}"
    fi
    
    echo ""
    echo -e "${YELLOW}[*] Waiting 3 seconds before next test...${NC}"
    sleep 3
    echo ""
}

# Check if target is reachable
echo -e "${YELLOW}[*] Checking if target is reachable...${NC}"
if timeout 5 bash -c "cat < /dev/null > /dev/tcp/${TARGET_IP}/${TARGET_PORT}" 2>/dev/null; then
    echo -e "${GREEN}[+] Target is reachable${NC}"
else
    echo -e "${RED}[-] Cannot reach target at ${TARGET_IP}:${TARGET_PORT}${NC}"
    echo -e "${RED}[-] Make sure MQTT broker is running${NC}"
    exit 1
fi
echo ""

# Run tests
run_test "poc_overflow" \
    "Integer Overflow Vulnerability" \
    "Tests integer overflow in variable byte integer decoding"

run_test "poc_overread" \
    "Buffer Over-read Vulnerability" \
    "Tests out-of-bounds read in user property parsing"

run_test "poc_publish" \
    "PUBLISH Heap Overflow" \
    "Tests heap buffer overflow in PUBLISH message parsing"

# Summary
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}  Test Suite Complete${NC}"
echo -e "${BLUE}========================================${NC}"
echo ""
echo -e "${YELLOW}Results:${NC}"
echo -e "  - If target crashed: ${GREEN}Vulnerabilities confirmed${NC}"
echo -e "  - If target still responding: Check logs for errors"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo -e "  1. Review server logs at: ${TARGET_IP}"
echo -e "  2. Check for core dumps"
echo -e "  3. Analyze memory corruption patterns"
echo -e "  4. Test with AddressSanitizer/Valgrind"
echo ""
echo -e "${RED}WARNING: These tests may crash the target system${NC}"
echo ""

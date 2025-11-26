# MQTT Security Vulnerability Research

This directory contains security vulnerability analysis and proof-of-concept exploits for the TrustCore MQTT implementation.

## Contents

1. **SECURITY_ANALYSIS.md** - Comprehensive vulnerability analysis document
   - Detailed descriptions of discovered vulnerabilities
   - Impact assessments and CVSS scores
   - Remediation recommendations

2. **poc_integer_overflow.c** - Integer overflow exploitation
   - Demonstrates CVE in variable byte integer decoding
   - Causes buffer overflow via malformed length encoding
   - Can lead to remote code execution

3. **poc_buffer_overread.c** - Information disclosure exploit
   - Out-of-bounds read in user property parsing
   - Leaks sensitive memory contents
   - Can bypass ASLR and leak pointers

4. **poc_publish_overflow.c** - Heap corruption exploit
   - Integer underflow in PUBLISH message parsing
   - Heap buffer overflow
   - Remote code execution potential

## Building the PoCs

```bash
# Integer overflow PoC
gcc -o poc_overflow poc_integer_overflow.c -Wall -O2

# Buffer overread PoC
gcc -o poc_overread poc_buffer_overread.c -Wall -O2

# Publish overflow PoC
gcc -o poc_publish poc_publish_overflow.c -Wall -O2
```

## Running the Exploits

**WARNING**: These exploits are for authorized security testing only. Only run against systems you own or have explicit permission to test.

```bash
# Test against local MQTT broker
./poc_overflow 127.0.0.1 1883

# Test against remote broker (with permission!)
./poc_overread 192.168.1.100 1883

# Run all tests
for poc in poc_overflow poc_overread poc_publish; do
    ./$poc 127.0.0.1 1883
    sleep 2
done
```

## Setting Up a Test Environment

To safely test these vulnerabilities, set up an isolated environment:

```bash
# Using Docker
docker run -d -p 1883:1883 --name mqtt-test trustcore-mqtt

# Or compile and run locally
cd /workspace
mkdir build && cd build
cmake ..
make
./mqtt_broker
```

## Vulnerability Summary

| ID | Type | Severity | Impact |
|----|------|----------|--------|
| #1 | Integer Overflow | Critical | RCE, DoS |
| #2 | Buffer Over-read | High | Info Disclosure |
| #3 | Heap Overflow | Critical | RCE, DoS |
| #4 | Race Condition | High | UAF, DoS |
| #5 | Auth Bypass | Medium | Protocol Violation |
| #6 | Resource Exhaustion | Medium | DoS |

## Detection

### Network-based Detection

Monitor for:
- MQTT packets with maximum variable byte integer values (0xFF 0xFF 0xFF 0x7F)
- User properties with length fields exceeding packet boundaries
- PUBLISH packets with inconsistent length fields
- Malformed CONNECT packets with unusual property lengths

### Host-based Detection

Monitor for:
- Segmentation faults in MQTT process
- Heap corruption detection triggers
- Abnormal memory allocation patterns
- Process crashes with core dumps

## Remediation

See SECURITY_ANALYSIS.md for detailed remediation steps. Summary:

1. Immediately patch integer overflow in `mqtt_util.c`
2. Add comprehensive bounds checking in all parsing functions
3. Implement resource limits for memory allocations
4. Add mutex protection for shared data structures
5. Deploy comprehensive fuzzing in CI/CD
6. Conduct security code review

## Responsible Disclosure

These vulnerabilities were discovered on 2025-11-26. Following responsible disclosure practices:

- **Vendor notification**: [PENDING]
- **Public disclosure**: 90 days after vendor notification
- **Proof-of-concept release**: After patches are available

## Legal Disclaimer

This research is provided for educational and defensive security purposes only. The author assumes no liability for misuse of this information. Always obtain proper authorization before security testing.

## References

- MQTT v5.0 Specification: https://docs.oasis-open.org/mqtt/mqtt/v5.0/
- CWE-190: Integer Overflow or Wraparound
- CWE-125: Out-of-bounds Read
- CWE-122: Heap-based Buffer Overflow
- CWE-362: Concurrent Execution using Shared Resource

## Contact

For questions about this research, contact: [security researcher email]

Last updated: 2025-11-26

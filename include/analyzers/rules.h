#pragma once
#include <cstdint>

using namespace std;

const uint64_t WINDOW_SECONDS = 300;
const int BRUTE_FORCE_LIMIT = 5;
const int PORT_SCAN_LIMIT = 10;

const uint16_t DANGEROUS_PORTS[] = {22, 23, 161, 445, 3389};
const uint16_t SUSPICIOUS_PORTS[] = {1337, 4444, 6667, 31337};

const uint8_t RULE_DANGEROUS_PORT = 1;
const uint8_t RULE_BRUTE_FORCE = 2;
const uint8_t RULE_PORT_SCAN = 3;
const uint8_t RULE_SUSPICIOUS_ALLOW = 4;
const uint8_t RULE_TELNET = 11;
const uint8_t RULE_VTY_NO_ACL = 12;
const uint8_t RULE_SSH_V1 = 13;
const uint8_t RULE_SNMP_DEFAULT = 14;
const uint8_t RULE_SNMP_RW = 15;
const uint8_t RULE_NO_ENCRYPTION = 16;
const uint8_t RULE_ENABLE_PASSWORD = 17;
const uint8_t RULE_HTTP_SERVER = 18;
const uint8_t RULE_PERMIT_ANY = 19;

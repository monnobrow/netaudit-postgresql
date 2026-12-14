#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

using namespace std;

class ThreatRecord{
public:
    uint32_t id = 0, correlatedId = 0;
    uint8_t recordType = 0;
    uint64_t timestamp = 0;
    char deviceName[32]{};

    uint32_t srcIp = 0, dstIp = 0;
    uint16_t srcPort = 0, dstPort = 0;
    uint8_t protocol = 0;

    uint8_t ruleId = 0, severity = 1, isDeleted = 0;
    char parameter[32]{}, value[64]{}, threatDescription[96]{};
};

const uint8_t RECORD_EVENT = 1;
const uint8_t RECORD_CONFIG = 2;

void SetText(char* field, string::size_type fieldSize, const string& text);
string GetText(const char* field, string::size_type fieldSize);
string RuleCode(uint8_t ruleId);

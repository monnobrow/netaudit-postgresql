#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "parsers/config_parser.h"
#include "record.h"

using namespace std;

class ConfigChecker{
private:
    bool StartsWith(const string& text, const string& start) const;
    bool HasCommand(const DeviceConfig& config, const string& start) const;
    ThreatRecord MakeProblem(const DeviceConfig& config, uint64_t timestamp, uint8_t ruleId, uint8_t severity, uint16_t port, const string& parameter, const string& value, const string& description) const;

public:
    vector<ThreatRecord> Check(const DeviceConfig& config, uint64_t timestamp) const;
};

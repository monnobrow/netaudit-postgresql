#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "record.h"

using namespace std;

class EventAnalyzer{
private:
    bool IsDangerousPort(uint16_t port) const;
    bool IsSuspiciousPort(uint16_t port) const;
    bool IsDenied(const ThreatRecord& event) const;
    ThreatRecord MakeOutput(const ThreatRecord& first, uint8_t ruleId, uint8_t severity, const string& parameter, const string& description) const;
    void FindBruteForce(const vector<ThreatRecord>& events, vector<ThreatRecord>& outputs) const;
    void FindPortScan(const vector<ThreatRecord>& events, vector<ThreatRecord>& outputs) const;

public:
    vector<ThreatRecord> Analyze(vector<ThreatRecord>& events) const;
};

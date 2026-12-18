#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "record.h"

using namespace std;

class CorrelationLink{
public:
    uint16_t port = 0;
    uint32_t eventId = 0, problemId = 0;
    uint8_t problemRuleId = 0;
    string explanation;
};

class AnalysisReport{
public:
    vector<ThreatRecord> events, problems;
    vector<CorrelationLink> links;
    vector<ThreatRecord> changedProblems;
    int deniedCount = 0, dangerousCount = 0, maxInWindow = 0, seriousProblems = 0;
    int eventSum = 0, problemSum = 0, index = 0;
    string formula, verdict;
};

class Correlator{
private:
    const int EVENT_WEIGHT = 2;
    const int CONFIG_WEIGHT = 3;
    const int LINK_WEIGHT = 10;

    bool IsDangerousPort(uint16_t port) const;
    bool IsDenied(const ThreatRecord& event) const;
    bool IsOutput(const ThreatRecord& event) const;
    uint16_t LinkedPort(uint8_t ruleId) const;
    string Explanation(uint8_t ruleId) const;
    int MaxInWindow(const vector<ThreatRecord>& events) const;
    const ThreatRecord* FindLinkedEvent(const ThreatRecord& problem, const vector<ThreatRecord>& events) const;
    string Formula(const AnalysisReport& report) const;

public:
    AnalysisReport Analyze(const vector<ThreatRecord>& records, uint32_t deviceIp) const;
    string Verdict(int index) const;
};

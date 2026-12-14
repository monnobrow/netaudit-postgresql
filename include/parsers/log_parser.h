#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "record.h"
#include "utils/ip_utils.h"

using namespace std;

class LogParseResult{
public:
    int lineCount = 0;
    vector<ThreatRecord> events;
    vector<string> warnings;
};

class LogParser{
private:
    int year;
    IpUtils ipUtils;
    bool ReadTime(const string& line, uint64_t& timestamp, string& host, string::size_type& restPos) const;
    string ReadField(const string& line, const string& name) const;
    bool ReadAction(const string& prefix, string& action, string& ruleName) const;
    bool ReadPort(const string& line, const string& name, uint16_t& port) const;
    bool ParseLine(const string& line, ThreatRecord& record) const;

public:
    explicit LogParser(int year);
    LogParseResult Parse(const string& text) const;
};

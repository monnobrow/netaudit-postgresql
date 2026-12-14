#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "utils/ip_utils.h"

using namespace std;

class ConfigLine{
public:
    int number = 0;
    string block;
    string text;
};

class DeviceConfig{
public:
    string hostname;
    uint32_t deviceIp = 0;
    int lineCount = 0;
    vector<ConfigLine> lines;
    vector<string> blocks;
};

class ConfigParser{
private:
    IpUtils ipUtils;
    string Trim(const string& text) const;
    bool StartsWith(const string& text, const string& start) const;

public:
    DeviceConfig Parse(const string& text) const;
};

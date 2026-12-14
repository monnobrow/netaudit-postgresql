#pragma once
#include <cstdint>
#include <string>

using namespace std;

class IpUtils{
public:
    bool Parse(const string& text, uint32_t& ip) const;
    uint32_t ParseOrThrow(const string& text) const;
    string ToString(uint32_t ip) const;
};

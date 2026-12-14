#include "utils/ip_utils.h"
#include <stdexcept>

using namespace std;

bool IpUtils::Parse(const string& text, uint32_t& ip) const{
    uint32_t result = 0;
    int parts = 0;
    string::size_type curPos = 0;
    while (parts < 4){
        string::size_type start = curPos;
        int number = 0;
        while (curPos < text.size() && text[curPos] >= '0' && text[curPos] <= '9'){
            number = number * 10 + (text[curPos] - '0');
            ++curPos;
            if (curPos - start > 3){
                return false;
            }
        }
        string::size_type length = curPos - start;
        if (length == 0 || number > 255 || (length > 1 && text[start] == '0')){
            return false;
        }
        result = (result << 8) | uint32_t(number);
        ++parts;
        if (parts < 4){
            if (curPos >= text.size() || text[curPos] != '.'){
                return false;
            }
            ++curPos;
        }
    }
    if (curPos != text.size()){
        return false;
    }
    ip = result;
    return true;
}

uint32_t IpUtils::ParseOrThrow(const string& text) const{
    uint32_t ip = 0;
    if (!Parse(text, ip)){
        throw runtime_error("Некорректный IPv4-адрес");
    }
    return ip;
}

string IpUtils::ToString(uint32_t ip) const{
    return to_string(ip >> 24) + "." + to_string((ip >> 16) & 255) + "." + to_string((ip >> 8) & 255) + "." + to_string(ip & 255);
}

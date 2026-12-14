#include "record.h"
#include <cstring>

using namespace std;

void SetText(char* field, string::size_type fieldSize, const string& text){
    memset(field, 0, fieldSize);
    string::size_type length = text.size();
    if (length > fieldSize - 1){
        length = fieldSize - 1;
        while (length > 0 && (static_cast<unsigned char>(text[length]) & 0xC0) == 0x80){
            --length;
        }
    }
    memcpy(field, text.data(), length);
}

string GetText(const char* field, string::size_type fieldSize){
    string::size_type length = 0;
    while (length < fieldSize && field[length] != '\0'){
        ++length;
    }
    return string(field, length);
}

string RuleCode(uint8_t ruleId){
    if (ruleId >= 1 && ruleId <= 4){
        return "ПЖ-" + to_string(ruleId);
    }
    if (ruleId >= 11 && ruleId <= 19){
        return "ПК-" + to_string(ruleId - 10);
    }
    return "";
}

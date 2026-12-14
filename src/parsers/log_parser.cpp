#include "parsers/log_parser.h"
#include <ctime>
#include <sstream>

using namespace std;

LogParser::LogParser(int year): year(year) {}

bool LogParser::ReadTime(const string& line, uint64_t& timestamp, string& host, string::size_type& restPos) const{
    const string months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    istringstream stream(line);
    string month, time;
    int day = 0;
    if (!(stream >> month >> day >> time >> host)){
        return false;
    }
    int monthIndex = -1;
    for (int i = 0; i < 12; ++i){
        if (months[i] == month){
            monthIndex = i;
        }
    }
    int hour = 0, minute = 0, second = 0;
    char colon1 = 0, colon2 = 0;
    istringstream timeStream(time);
    timeStream >> hour >> colon1 >> minute >> colon2 >> second;
    if (monthIndex < 0 || day < 1 || day > 31 || !timeStream || colon1 != ':' || colon2 != ':' || hour > 23 || minute > 59 || second > 59){
        return false;
    }
    tm moment = {};
    moment.tm_year = year - 1900;
    moment.tm_mon = monthIndex;
    moment.tm_mday = day;
    moment.tm_hour = hour;
    moment.tm_min = minute;
    moment.tm_sec = second;
    timestamp = uint64_t(timegm(&moment));
    restPos = stream.eof() ? line.size() : string::size_type(stream.tellg());
    return true;
}

string LogParser::ReadField(const string& line, const string& name) const{
    string key = " " + name + "=";
    string::size_type pos = line.find(key);
    if (pos == string::npos){
        return "";
    }
    pos += key.size();
    string::size_type end = line.find(' ', pos);
    if (end == string::npos){
        end = line.size();
    }
    return line.substr(pos, end - pos);
}

bool LogParser::ReadPort(const string& line, const string& name, uint16_t& port) const{
    string text = ReadField(line, name);
    if (text.empty() || text.size() > 5){
        return false;
    }
    int number = 0;
    for (char curChar : text){
        if (curChar < '0' || curChar > '9'){
            return false;
        }
        number = number * 10 + (curChar - '0');
    }
    if (number > 65535){
        return false;
    }
    port = uint16_t(number);
    return true;
}

bool LogParser::ReadAction(const string& prefix, string& action, string& ruleName) const{
    string::size_type open = prefix.find("[UFW ");
    if (open != string::npos){
        string::size_type close = prefix.find(']', open);
        if (close == string::npos){
            return false;
        }
        ruleName = prefix.substr(open + 1, close - open - 1);
    } else{
        string::size_type start = prefix.find_first_not_of(' ');
        string::size_type end = prefix.find_last_not_of(" :");
        if (start == string::npos || end == string::npos || end < start){
            return false;
        }
        ruleName = prefix.substr(start, end - start + 1);
    }
    if (ruleName.find("DROP") != string::npos){
        action = "DROP";
    } else if (ruleName.find("BLOCK") != string::npos || ruleName.find("DENY") != string::npos || ruleName.find("REJECT") != string::npos){
        action = "DENY";
    } else if (ruleName.find("ALLOW") != string::npos || ruleName.find("ACCEPT") != string::npos){
        action = "ALLOW";
    } else{
        return false;
    }
    return true;
}

bool LogParser::ParseLine(const string& line, ThreatRecord& record) const{
    uint64_t timestamp = 0;
    string host;
    string::size_type restPos = 0;
    if (!ReadTime(line, timestamp, host, restPos)){
        return false;
    }
    string::size_type kernelPos = line.find("kernel:", restPos);
    string::size_type inPos = line.find(" IN=", restPos);
    if (kernelPos == string::npos || inPos == string::npos || inPos < kernelPos){
        return false;
    }
    string prefix = line.substr(kernelPos + 7, inPos - kernelPos - 7);
    if (prefix.find(" [") == 0 && prefix.find(']') != string::npos && prefix[2] >= '0' && prefix[2] <= '9'){
        prefix = prefix.substr(prefix.find(']') + 1);
    }
    string action, ruleName;
    if (!ReadAction(prefix, action, ruleName)){
        return false;
    }
    record = ThreatRecord{};
    record.recordType = RECORD_EVENT;
    record.timestamp = timestamp;
    SetText(record.deviceName, sizeof(record.deviceName), host);
    SetText(record.parameter, sizeof(record.parameter), ruleName);
    SetText(record.value, sizeof(record.value), action);
    if (!ipUtils.Parse(ReadField(line, "SRC"), record.srcIp) || !ipUtils.Parse(ReadField(line, "DST"), record.dstIp)){
        return false;
    }
    string protocol = ReadField(line, "PROTO");
    if (protocol == "TCP" || protocol == "6"){
        record.protocol = 6;
    } else if (protocol == "UDP" || protocol == "17"){
        record.protocol = 17;
    } else if (protocol == "ICMP" || protocol == "1"){
        record.protocol = 1;
        return true;
    } else{
        return false;
    }
    return ReadPort(line, "SPT", record.srcPort) && ReadPort(line, "DPT", record.dstPort);
}

LogParseResult LogParser::Parse(const string& text) const{
    LogParseResult result;
    istringstream stream(text);
    string line;
    while (getline(stream, line)){
        if (!line.empty() && line.back() == '\r'){
            line.pop_back();
        }
        ++result.lineCount;
        if (line.empty()){
            continue;
        }
        ThreatRecord record;
        if (ParseLine(line, record)){
            result.events.push_back(record);
        } else{
            result.warnings.push_back("Строка " + to_string(result.lineCount) + ": неверный формат");
        }
    }
    return result;
}

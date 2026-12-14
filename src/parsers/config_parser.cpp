#include "parsers/config_parser.h"
#include <sstream>

using namespace std;

string ConfigParser::Trim(const string& text) const{
    string::size_type start = text.find_first_not_of(" \t\r");
    if (start == string::npos){
        return "";
    }
    string::size_type end = text.find_last_not_of(" \t\r");
    return text.substr(start, end - start + 1);
}

bool ConfigParser::StartsWith(const string& text, const string& start) const{
    return text.compare(0, start.size(), start) == 0;
}

DeviceConfig ConfigParser::Parse(const string& text) const{
    DeviceConfig config;
    istringstream stream(text);
    string line;
    string curBlock;
    while (getline(stream, line)){
        ++config.lineCount;
        string command = Trim(line);
        if (command.empty() || command[0] == '!'){
            continue;
        }
        bool isInner = line[0] == ' ' || line[0] == '\t';
        if (!isInner){
            if (StartsWith(command, "interface ") || StartsWith(command, "line ") || StartsWith(command, "ip access-list ") || StartsWith(command, "router ")){
                curBlock = command;
                config.blocks.push_back(command);
            } else{
                curBlock = "";
            }
        }
        if (StartsWith(command, "hostname ")){
            config.hostname = Trim(command.substr(9));
        }
        if (isInner && StartsWith(curBlock, "interface ") && StartsWith(command, "ip address ") && config.deviceIp == 0){
            istringstream words(command.substr(11));
            string address;
            words >> address;
            ipUtils.Parse(address, config.deviceIp);
        }
        ConfigLine configLine;
        configLine.number = config.lineCount;
        configLine.block = isInner ? curBlock : "";
        configLine.text = command;
        config.lines.push_back(configLine);
    }
    return config;
}

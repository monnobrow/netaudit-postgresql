#include "analyzers/config_checker.h"
#include <sstream>
#include "analyzers/rules.h"

using namespace std;

bool ConfigChecker::StartsWith(const string& text, const string& start) const{
    return text.compare(0, start.size(), start) == 0;
}

bool ConfigChecker::HasCommand(const DeviceConfig& config, const string& start) const{
    for (const ConfigLine& line : config.lines){
        if (StartsWith(line.text, start)){
            return true;
        }
    }
    return false;
}

ThreatRecord ConfigChecker::MakeProblem(const DeviceConfig& config, uint64_t timestamp, uint8_t ruleId, uint8_t severity, uint16_t port, const string& parameter, const string& value, const string& description) const{
    ThreatRecord record;
    record.recordType = RECORD_CONFIG;
    record.timestamp = timestamp;
    SetText(record.deviceName, sizeof(record.deviceName), config.hostname);
    record.dstIp = config.deviceIp;
    record.dstPort = port;
    record.protocol = port == 0 ? 0 : (port == 161 ? 17 : 6);
    record.ruleId = ruleId;
    record.severity = severity;
    SetText(record.parameter, sizeof(record.parameter), parameter);
    SetText(record.value, sizeof(record.value), value);
    SetText(record.threatDescription, sizeof(record.threatDescription), description);
    return record;
}

vector<ThreatRecord> ConfigChecker::Check(const DeviceConfig& config, uint64_t timestamp) const{
    vector<ThreatRecord> problems;
    for (const string& block : config.blocks){
        if (!StartsWith(block, "line vty")){
            continue;
        }
        bool hasAccessClass = false;
        for (const ConfigLine& line : config.lines){
            if (line.block != block){
                continue;
            }
            if (StartsWith(line.text, "transport input") && (line.text.find("telnet") != string::npos || line.text.find(" all") != string::npos)){
                problems.push_back(MakeProblem(config, timestamp, RULE_TELNET, 4, 23, block, line.text, "Включён Telnet для удалённого доступа"));
            }
            if (StartsWith(line.text, "access-class")){
                hasAccessClass = true;
            }
        }
        if (!hasAccessClass){
            problems.push_back(MakeProblem(config, timestamp, RULE_VTY_NO_ACL, 3, 22, block, "нет access-class","Удалённый доступ не ограничен"));
        }
    }

    bool hasEnableSecret = HasCommand(config, "enable secret");
    for (const ConfigLine& line : config.lines){
        const string& text = line.text;
        if (text == "ip ssh version 1"){
            problems.push_back(MakeProblem(config, timestamp, RULE_SSH_V1, 4, 22, "ip ssh version", text, "Устаревшая версия SSH"));
        }
        if (StartsWith(text, "snmp-server community ")){
            istringstream words(text.substr(22));
            string community, access;
            words >> community >> access;
            if (community == "public" || community == "private"){
                problems.push_back(MakeProblem(config, timestamp, RULE_SNMP_DEFAULT, 4, 161, "snmp-server community", text, "Стандартная строка сообщества SNMP"));
            }
            if (access == "RW" || access == "rw"){
                problems.push_back(MakeProblem(config, timestamp, RULE_SNMP_RW, 5, 161, "snmp-server community", text, "Доступ SNMP на запись"));
            }
        }
        if (StartsWith(text, "enable password") && !hasEnableSecret){
            problems.push_back(MakeProblem(config, timestamp, RULE_ENABLE_PASSWORD, 4, 0, "enable password", "enable password ***", "Слабая защита привилегированного режима"));
        }
        if (StartsWith(text, "ip http server")){
            problems.push_back(MakeProblem(config, timestamp, RULE_HTTP_SERVER, 3, 80, "ip http server", text, "Включено управление по HTTP"));
        }
        if (text.find("permit ip any any") != string::npos){
            problems.push_back(MakeProblem(config, timestamp, RULE_PERMIT_ANY, 5, 0, "access-list", text, "Список доступа разрешает весь трафик"));
        }
    }

    if (!HasCommand(config, "service password-encryption")){
        problems.push_back(MakeProblem(config, timestamp, RULE_NO_ENCRYPTION, 3, 0, "service password-encryption", "команда отсутствует", "Пароли хранятся в открытом виде"));
    }
    return problems;
}

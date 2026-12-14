#include "analyzers/event_analyzer.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <tuple>
#include "analyzers/rules.h"

using namespace std;

using EventIndex = vector<ThreatRecord>::size_type;

bool EventAnalyzer::IsDangerousPort(uint16_t port) const{
    for (uint16_t dangerous : DANGEROUS_PORTS){
        if (port == dangerous){
            return true;
        }
    }
    return false;
}

bool EventAnalyzer::IsSuspiciousPort(uint16_t port) const{
    for (uint16_t suspicious : SUSPICIOUS_PORTS){
        if (port == suspicious){
            return true;
        }
    }
    return false;
}

bool EventAnalyzer::IsDenied(const ThreatRecord& event) const{
    string action = GetText(event.value, sizeof(event.value));
    return action == "DENY" || action == "DROP";
}

ThreatRecord EventAnalyzer::MakeOutput(const ThreatRecord& first, uint8_t ruleId, uint8_t severity, const string& parameter, const string& description) const{
    ThreatRecord output;
    output.recordType = RECORD_EVENT;
    output.timestamp = first.timestamp;
    memcpy(output.deviceName, first.deviceName, sizeof(output.deviceName));
    output.srcIp = first.srcIp;
    output.dstIp = first.dstIp;
    output.protocol = first.protocol;
    output.ruleId = ruleId;
    output.severity = severity;
    SetText(output.parameter, sizeof(output.parameter), parameter);
    SetText(output.value, sizeof(output.value), "DENY");
    SetText(output.threatDescription, sizeof(output.threatDescription), description);
    return output;
}

void EventAnalyzer::FindBruteForce(const vector<ThreatRecord>& events, vector<ThreatRecord>& outputs) const{
    using Groups = map<tuple<uint32_t, uint32_t, uint16_t>, vector<EventIndex>>;
    Groups groups;
    for (EventIndex i = 0; i < events.size(); ++i){
        if (IsDenied(events[i]) && events[i].protocol != 1){
            groups[make_tuple(events[i].srcIp, events[i].dstIp, events[i].dstPort)].push_back(i);
        }
    }
    for (Groups::value_type& group : groups){
        vector<EventIndex>& indexes = group.second;
        sort(indexes.begin(), indexes.end(), [&events](EventIndex first, EventIndex second){
            return events[first].timestamp < events[second].timestamp;
        });
        EventIndex left = 0;
        for (EventIndex right = 0; right < indexes.size(); ++right){
            while (events[indexes[right]].timestamp - events[indexes[left]].timestamp > WINDOW_SECONDS){
                ++left;
            }
            int count = int(right - left + 1);
            if (count >= BRUTE_FORCE_LIMIT){
                while (right + 1 < indexes.size() && events[indexes[right + 1]].timestamp - events[indexes[left]].timestamp <= WINDOW_SECONDS){
                    ++right;
                }
                count = int(right - left + 1);
                const ThreatRecord& first = events[indexes[left]];
                string description = "Подбор пароля к порту " + to_string(first.dstPort) + ": " + to_string(count) + " попыток за 5 мин";
                ThreatRecord output = MakeOutput(first, RULE_BRUTE_FORCE, 4, "BRUTE_FORCE", description);
                output.dstPort = first.dstPort;
                outputs.push_back(output);
                break;
            }
        }
    }
}

void EventAnalyzer::FindPortScan(const vector<ThreatRecord>& events, vector<ThreatRecord>& outputs) const{
    using Groups = map<pair<uint32_t, uint32_t>, vector<EventIndex>>;
    Groups groups;
    for (EventIndex i = 0; i < events.size(); ++i){
        if (events[i].protocol == 6 || events[i].protocol == 17){
            groups[make_pair(events[i].srcIp, events[i].dstIp)].push_back(i);
        }
    }
    for (Groups::value_type& group : groups){
        vector<EventIndex>& indexes = group.second;
        sort(indexes.begin(), indexes.end(), [&events](EventIndex first, EventIndex second){
            return events[first].timestamp < events[second].timestamp;
        });
        map<uint16_t, int> portsInWindow;
        EventIndex left = 0;
        for (EventIndex right = 0; right < indexes.size(); ++right){
            ++portsInWindow[events[indexes[right]].dstPort];
            while (events[indexes[right]].timestamp - events[indexes[left]].timestamp > WINDOW_SECONDS){
                uint16_t oldPort = events[indexes[left]].dstPort;
                if (--portsInWindow[oldPort] == 0){
                    portsInWindow.erase(oldPort);
                }
                ++left;
            }
            if (int(portsInWindow.size()) >= PORT_SCAN_LIMIT){
                while (right + 1 < indexes.size() && events[indexes[right + 1]].timestamp - events[indexes[left]].timestamp <= WINDOW_SECONDS){
                    ++right;
                    ++portsInWindow[events[indexes[right]].dstPort];
                }
                const ThreatRecord& first = events[indexes[left]];
                string description = "Сканирование портов: " + to_string(portsInWindow.size()) + " разных портов за 5 мин";
                outputs.push_back(MakeOutput(first, RULE_PORT_SCAN, 5, "PORT_SCAN", description));
                break;
            }
        }
    }
}

vector<ThreatRecord> EventAnalyzer::Analyze(vector<ThreatRecord>& events) const{
    for (ThreatRecord& event : events){
        string action = GetText(event.value, sizeof(event.value));
        if (action == "ALLOW" && IsSuspiciousPort(event.dstPort)){
            event.ruleId = RULE_SUSPICIOUS_ALLOW;
            event.severity = 4;
            SetText(event.threatDescription, sizeof(event.threatDescription), "Разрешено соединение с подозрительным портом " + to_string(event.dstPort));
        } else if (event.protocol != 1 && IsDangerousPort(event.dstPort)){
            event.ruleId = RULE_DANGEROUS_PORT;
            event.severity = 2;
            SetText(event.threatDescription, sizeof(event.threatDescription), "Обращение к опасной службе, порт " + to_string(event.dstPort));
        }
    }
    vector<ThreatRecord> outputs;
    FindBruteForce(events, outputs);
    FindPortScan(events, outputs);
    return outputs;
}

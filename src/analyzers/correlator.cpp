#include "analyzers/correlator.h"
#include <algorithm>
#include <map>
#include "analyzers/rules.h"

using namespace std;

bool Correlator::IsDangerousPort(uint16_t port) const{
    for (uint16_t dangerous : DANGEROUS_PORTS){
        if (port == dangerous){
            return true;
        }
    }
    return false;
}

bool Correlator::IsDenied(const ThreatRecord& event) const{
    string action = GetText(event.value, sizeof(event.value));
    return action == "DENY" || action == "DROP";
}

bool Correlator::IsOutput(const ThreatRecord& event) const{
    return event.ruleId == RULE_BRUTE_FORCE || event.ruleId == RULE_PORT_SCAN;
}

uint16_t Correlator::LinkedPort(uint8_t ruleId) const{
    switch (ruleId){
        case RULE_TELNET:
            return 23;
        case RULE_VTY_NO_ACL:
        case RULE_SSH_V1:
            return 22;
        case RULE_SNMP_DEFAULT:
        case RULE_SNMP_RW:
            return 161;
        case RULE_HTTP_SERVER:
            return 80;
        default:
            return 0;
    }
}

string Correlator::Explanation(uint8_t ruleId) const{
    switch (ruleId){
        case RULE_TELNET:
            return "Попытки доступа по Telnet при включённом Telnet";
        case RULE_VTY_NO_ACL:
        case RULE_SSH_V1:
            return "Попытки доступа по SSH к устройству с незащищённым SSH";
        case RULE_SNMP_DEFAULT:
        case RULE_SNMP_RW:
            return "Обращения к SNMP при слабой настройке SNMP";
        case RULE_HTTP_SERVER:
            return "Обращения к веб-управлению при включённом HTTP";
        case RULE_PERMIT_ANY:
            return "Сканирование устройства, список доступа которого разрешает весь трафик";
        default:
            return "";
    }
}

int Correlator::MaxInWindow(const vector<ThreatRecord>& events) const{
    vector<uint64_t> times;
    for (const ThreatRecord& event : events){
        if (!IsOutput(event)){
            times.push_back(event.timestamp);
        }
    }
    sort(times.begin(), times.end());
    int best = 0;
    vector<uint64_t>::size_type left = 0;
    for (vector<uint64_t>::size_type right = 0; right < times.size(); ++right){
        while (times[right] - times[left] > WINDOW_SECONDS){
            ++left;
        }
        best = max(best, int(right - left + 1));
    }
    return best;
}

const ThreatRecord* Correlator::FindLinkedEvent(const ThreatRecord& problem, const vector<ThreatRecord>& events) const{
    if (problem.ruleId == RULE_PERMIT_ANY){
        for (const ThreatRecord& event : events){
            if (event.ruleId == RULE_PORT_SCAN){
                return &event;
            }
        }
        return nullptr;
    }
    uint16_t port = LinkedPort(problem.ruleId);
    if (port == 0){
        return nullptr;
    }
    for (const ThreatRecord& event : events){
        if (IsDenied(event) && event.protocol != 1 && event.dstPort == port){
            return &event;
        }
    }
    return nullptr;
}

string Correlator::Formula(const AnalysisReport& report) const{
    vector<string> parts;
    map<int, int, greater<int>> eventsBySeverity;
    for (const ThreatRecord& event : report.events){
        ++eventsBySeverity[event.severity];
    }
    for (const pair<const int, int>& group : eventsBySeverity){
        parts.push_back(to_string(group.second) + " × " + to_string(group.first) + " × " + to_string(EVENT_WEIGHT));
    }
    if (!report.problems.empty()){
        string sum;
        for (const ThreatRecord& problem : report.problems){
            sum += (sum.empty() ? "" : " + ") + to_string(problem.severity);
        }
        parts.push_back((report.problems.size() > 1 ? "(" + sum + ")" : sum) + " × " + to_string(CONFIG_WEIGHT));
    }
    if (!report.links.empty()){
        parts.push_back(to_string(report.links.size()) + " × " + to_string(LINK_WEIGHT));
    }
    string formula = "I = ";
    for (vector<string>::size_type i = 0; i < parts.size(); ++i){
        formula += (i == 0 ? "" : " + ") + parts[i];
    }
    return formula + (parts.empty() ? "0" : " = " + to_string(report.index));
}

string Correlator::Verdict(int index) const{
    if (index <= 30){
        return "низкий риск";
    }
    if (index <= 60){
        return "средний риск";
    }
    if (index <= 100){
        return "высокий риск";
    }
    return "критический риск";
}

AnalysisReport Correlator::Analyze(const vector<ThreatRecord>& records, uint32_t deviceIp) const{
    AnalysisReport report;
    for (const ThreatRecord& record : records){
        if (record.isDeleted || record.dstIp != deviceIp){
            continue;
        }
        if (record.recordType == RECORD_EVENT){
            report.events.push_back(record);
        } else{
            report.problems.push_back(record);
        }
    }

    for (const ThreatRecord& event : report.events){
        report.eventSum += event.severity * EVENT_WEIGHT;
        if (IsOutput(event)){
            continue;
        }
        if (IsDenied(event)){
            ++report.deniedCount;
        }
        if (IsDangerousPort(event.dstPort) && event.protocol != 1){
            ++report.dangerousCount;
        }
    }
    report.maxInWindow = MaxInWindow(report.events);

    for (ThreatRecord& problem : report.problems){
        report.problemSum += problem.severity * CONFIG_WEIGHT;
        if (problem.severity >= 3){
            ++report.seriousProblems;
        }
        const ThreatRecord* event = FindLinkedEvent(problem, report.events);
        uint32_t linkedId = event ? event->id : 0;
        if (event){
            CorrelationLink link;
            link.port = event->dstPort;
            link.eventId = event->id;
            link.problemId = problem.id;
            link.problemRuleId = problem.ruleId;
            link.explanation = Explanation(problem.ruleId);
            report.links.push_back(link);
        }
        if (problem.correlatedId != linkedId){
            problem.correlatedId = linkedId;
            report.changedProblems.push_back(problem);
        }
    }

    report.index = report.eventSum + report.problemSum + LINK_WEIGHT * int(report.links.size());
    report.formula = Formula(report);
    report.verdict = Verdict(report.index);
    return report;
}

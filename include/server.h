#pragma once
#include <cstddef>
#include <map>
#include <mutex>
#include <string>
#include <vector>
#include "analyzers/correlator.h"
#include "auth.h"
#include "httplib.h"
#include "json.hpp"
#include "record.h"
#include "storage.h"
#include "utils/ip_utils.h"

using namespace std;
using json = nlohmann::json;

class Server{
private:
    const int MAX_UPLOAD_SIZE = 5242880;
    const int PAGE_SIZE = 50;

    uint32_t ParseRecordId(const string& text) const;

    Storage& storage;
    Auth& auth;
    httplib::SSLServer http;
    mutex dataMutex;
    IpUtils ipUtils;
    struct Registry {
        vector<ThreatRecord> records;
        uint64_t builtAt;
    };
    map<int, Registry> registries;

    void SetupAuthRoutes();
    void SetupStatsRoutes();
    void SetupImportRoutes();
    void SetupRecordRoutes();
    void SetupAnalysisRoutes();
    void SetupErrors();

    optional<int> CheckToken(const httplib::Request& request, httplib::Response& response);
    string ReadToken(const httplib::Request& request) const;
    void SendJson(httplib::Response& response, const json& body, int status = 200) const;
    void SendError(httplib::Response& response, int status, const string& message) const;
    json ReadBody(const httplib::Request& request) const;

    json RecordToJson(const ThreatRecord& record) const;
    void FillRecord(const json& body, ThreatRecord& record) const;
    json ImportLog(int userId, const string& text, int year);
    json ImportConfig(int userId, const string& text, const string& deviceIp);
    json ReportToJson(const AnalysisReport& report) const;
    json RegistryToJson(const Registry& registry) const;

public:
    Server(Storage& storage, Auth& auth);
    void Run(const string& host, int port);
};

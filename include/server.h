#pragma once
#include <cstddef>
#include <mutex>
#include <string>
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
    const string::size_type MAX_UPLOAD_SIZE = 5 * 1024 * 1024;
    const int PAGE_SIZE = 50;

    uint32_t ParseRecordId(const string& text) const;

    Storage& storage;
    Auth& auth;
    httplib::Server http;
    mutex dataMutex;
    IpUtils ipUtils;

    void SetupAuthRoutes();
    void SetupStatsRoutes();
    void SetupImportRoutes();
    void SetupRecordRoutes();
    void SetupErrors();

    bool CheckToken(const httplib::Request& request, httplib::Response& response);
    string ReadToken(const httplib::Request& request) const;
    void SendJson(httplib::Response& response, const json& body, int status = 200) const;
    void SendError(httplib::Response& response, int status, const string& message) const;
    json ReadBody(const httplib::Request& request) const;

    json RecordToJson(const ThreatRecord& record) const;
    void FillRecord(const json& body, ThreatRecord& record) const;
    json ImportLog(const string& text, int year);
    json ImportConfig(const string& text, const string& deviceIp);

public:
    Server(Storage& storage, Auth& auth);
    void Run(const string& host, int port);
};

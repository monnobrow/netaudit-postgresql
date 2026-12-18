#include "server.h"
#include <algorithm>
#include <ctime>
#include <functional>
#include <limits>
#include <map>
#include <stdexcept>
#include "analyzers/config_checker.h"
#include "analyzers/event_analyzer.h"
#include "parsers/config_parser.h"
#include "parsers/log_parser.h"

using namespace std;

uint32_t Server::ParseRecordId(const string& text) const{
    unsigned long long id = stoull(text);
    if (id > numeric_limits<int32_t>::max()){
        throw runtime_error("ID превышает допустимый диапазон");
    }
    return uint32_t(id);
}

Server::Server(Storage& storage, Auth& auth): storage(storage), auth(auth),
    http("certs/cert.pem", "certs/key.pem"){
    if (!http.is_valid()){
        throw runtime_error("Не удалось загрузить TLS-сертификат и ключ из certs/. Выполните make cert.");
    }
    SetupAuthRoutes();
    SetupStatsRoutes();
    SetupImportRoutes();
    SetupRecordRoutes();
    SetupAnalysisRoutes();
    SetupErrors();
    http.set_mount_point("/", "./frontend");
}

void Server::Run(const string& host, int port){
    if (!http.listen(host, port)){
        throw runtime_error("Не удалось запустить сервер на " + host + ":" + to_string(port));
    }
}


void Server::SendJson(httplib::Response& response, const json& body, int status) const{
    response.status = status;
    response.set_content(body.dump(), "application/json; charset=utf-8");
}

void Server::SendError(httplib::Response& response, int status, const string& message) const{
    SendJson(response, json{{"success", false}, {"error", message}}, status);
}

string Server::ReadToken(const httplib::Request& request) const{
    string header = request.get_header_value("Authorization");
    const string prefix = "Bearer ";
    if (header.compare(0, prefix.size(), prefix) != 0){
        return "";
    }
    return header.substr(prefix.size());
}

optional<int> Server::CheckToken(const httplib::Request& request, httplib::Response& response){
    auto userId = auth.CurrentUserId(ReadToken(request));
    if (!userId){
        SendError(response, 401, "Требуется вход");
    }
    return userId;
}

json Server::ReadBody(const httplib::Request& request) const{
    json body = json::parse(request.body, nullptr, false);
    if (body.is_discarded() || !body.is_object()){
        throw runtime_error("Некорректный JSON в запросе");
    }
    return body;
}

void Server::SetupErrors(){
    http.set_exception_handler([this](const httplib::Request&, httplib::Response& response, exception_ptr error){
        try{
            rethrow_exception(error);
        } catch (const DatabaseError& exc){
            SendError(response, 500, exc.what());
        } catch (const exception& exc){
            SendError(response, 400, exc.what());
        } catch (...){
            SendError(response, 500, "Внутренняя ошибка сервера");
        }
    });
    http.set_error_handler([this](const httplib::Request& request, httplib::Response& response){
        if (response.body.empty() && request.path.compare(0, 5, "/api/") == 0){
            SendError(response, response.status, "Неизвестный запрос");
        }
    });
}


void Server::SetupAuthRoutes(){
    http.Get("/api/auth/status", [this](const httplib::Request&, httplib::Response& response){
        SendJson(response, json{{"has_user", auth.HasUser()}});
    });

    http.Post("/api/auth/register", [this](const httplib::Request& request, httplib::Response& response){
        json body = ReadBody(request);
        if (!body.contains("login") || !body.contains("password") || !body["login"].is_string() || !body["password"].is_string()){
            throw runtime_error("Укажите логин и пароль");
        }
        try{
            auth.Register(body["login"], body["password"]);
        } catch (const logic_error& error){
            SendError(response, 409, error.what());
            return;
        }
        SendJson(response, json{{"success", true}});
    });

    http.Post("/api/auth/login", [this](const httplib::Request& request, httplib::Response& response){
        json body = ReadBody(request);
        if (!body.contains("login") || !body.contains("password") || !body["login"].is_string() || !body["password"].is_string()){
            SendError(response, 401, "Неверные учётные данные");
            return;
        }
        try{
            string token = auth.Login(body["login"], body["password"]);
            SendJson(response, json{{"success", true}, {"token", token}});
        } catch (const invalid_argument&){
            SendError(response, 401, "Неверные учётные данные");
        }
    });

    http.Post("/api/auth/logout", [this](const httplib::Request& request, httplib::Response& response){
        auth.Logout(ReadToken(request));
        SendJson(response, json{{"success", true}});
    });
}


void Server::SetupStatsRoutes(){
    http.Get("/api/stats", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        lock_guard<mutex> lock(dataMutex);
        int events = 0, configs = 0, high = 0;
        map<uint8_t, int> ruleCounts;
        json recentConfigs = json::array();
        const vector<ThreatRecord> records = storage.ReadAll(*userId);
        for (vector<ThreatRecord>::const_reverse_iterator it = records.rbegin(); it != records.rend(); ++it){
            const ThreatRecord& record = *it;
            if (record.isDeleted){
                continue;
            }
            if (record.recordType == RECORD_EVENT){
                ++events;
            } else{
                ++configs;
                if (recentConfigs.size() < 5){
                    recentConfigs.push_back(RecordToJson(record));
                }
            }
            if (record.ruleId != 0){
                ++ruleCounts[record.ruleId];
            }
            if (record.severity >= 4){
                ++high;
            }
        }
        json rules = json::array();
        for (const pair<const uint8_t, int>& rule : ruleCounts){
            rules.push_back(json{{"code", RuleCode(rule.first)}, {"count", rule.second}});
        }
        SendJson(response, json{{"records", events + configs}, {"events", events}, {"configs", configs}, {"high", high}, {"rules", rules}, {"recent_configs", recentConfigs}});
    });
}


json Server::ImportLog(int userId, const string& text, int year){
    LogParser parser(year);
    LogParseResult result = parser.Parse(text);
    if (result.events.empty()){
        throw runtime_error("В файле нет ни одной распознанной строки журнала");
    }
    EventAnalyzer analyzer;
    vector<ThreatRecord> outputs = analyzer.Analyze(result.events);

    map<string, int> rules;
    lock_guard<mutex> lock(dataMutex);
    storage.AppendBatch(userId, result.events, outputs);
    for (const ThreatRecord& event : result.events){
        if (event.ruleId != 0){
            ++rules[RuleCode(event.ruleId)];
        }
    }
    for (const ThreatRecord& output : outputs){
        ++rules[RuleCode(output.ruleId)];
    }
    string message = "Обработано " + to_string(result.lineCount) + " строк, распознано " + to_string(result.events.size()) + " событий, ошибок " + to_string(result.warnings.size());
    return json{{"success", true}, {"kind", "log"}, {"processed", result.lineCount},
                {"recognized", result.events.size()}, {"errors", result.warnings.size()},
                {"warnings", result.warnings}, {"added", result.events.size() + outputs.size()},
                {"rules", rules}, {"message", message}};
}

json Server::ImportConfig(int userId, const string& text, const string& deviceIp){
    ConfigParser parser;
    DeviceConfig config = parser.Parse(text);
    if (config.lines.empty()){
        throw runtime_error("В файле нет команд конфигурации");
    }
    if (!deviceIp.empty()){
        config.deviceIp = ipUtils.ParseOrThrow(deviceIp);
    }
    if (config.deviceIp == 0){
        throw runtime_error("В конфигурации нет IP-адреса интерфейса, укажите IP-адрес устройства");
    }
    if (config.hostname.empty()){
        config.hostname = "device";
    }
    ConfigChecker checker;
    vector<ThreatRecord> problems = checker.Check(config, uint64_t(time(nullptr)));

    map<string, int> rules;
    lock_guard<mutex> lock(dataMutex);
    storage.AppendBatch(userId, problems);
    for (const ThreatRecord& problem : problems){
        ++rules[RuleCode(problem.ruleId)];
    }
    string message = "Обработано " + to_string(config.lineCount) + " строк конфигурации устройства " + config.hostname + ", найдено проблем " + to_string(problems.size());
    return json{{"success", true}, {"kind", "config"}, {"processed", config.lineCount},
                {"recognized", config.lines.size()}, {"errors", 0}, {"warnings", json::array()},
                {"added", problems.size()}, {"rules", rules}, {"message", message}};
}

void Server::SetupImportRoutes(){
    http.Post("/api/import", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        if (!request.has_file("file")){
            throw runtime_error("Файл не выбран");
        }
        const httplib::MultipartFormData& file = request.get_file_value("file");
        if (file.content.empty()){
            throw runtime_error("Файл пуст");
        }
        if (file.content.size() > static_cast<size_t>(MAX_UPLOAD_SIZE)){
            throw runtime_error("Файл больше 5 МБ");
        }
        if (file.content.find('\0') != string::npos){
            throw runtime_error("Неподдерживаемый тип файла");
        }
        string type = request.has_file("type") ? request.get_file_value("type").content : "";
        string name = file.filename;
        transform(name.begin(), name.end(), name.begin(), ::tolower);
        if (type.empty()){
            if (name.size() > 4 && name.compare(name.size() - 4, 4, ".log") == 0){
                type = "log";
            } else if (name.size() > 5 && (name.compare(name.size() - 5, 5, ".conf") == 0)){
                type = "config";
            } else if (name.size() > 4 && name.compare(name.size() - 4, 4, ".cfg") == 0){
                type = "config";
            }
        }
        if (type == "log"){
            int year = 0;
            string yearText = request.has_file("year") ? request.get_file_value("year").content : "";
            if (yearText.empty()){
                time_t now = time(nullptr);
                year = gmtime(&now)->tm_year + 1900;
            } else{
                year = atoi(yearText.c_str());
            }
            if (year < 2000 || year > 2100){
                throw runtime_error("Год событий должен быть от 2000 до 2100");
            }
            SendJson(response, ImportLog(*userId, file.content, year));
        } else if (type == "config"){
            string deviceIp = request.has_file("device_ip") ? request.get_file_value("device_ip").content : "";
            SendJson(response, ImportConfig(*userId, file.content, deviceIp));
        } else{
            throw runtime_error("Неподдерживаемый тип файла");
        }
    });
}


json Server::RecordToJson(const ThreatRecord& record) const{
    return json{{"id", record.id},
                {"record_type", record.recordType},
                {"timestamp", record.timestamp},
                {"device_name", GetText(record.deviceName, sizeof(record.deviceName))},
                {"src_ip", record.srcIp == 0 ? "" : ipUtils.ToString(record.srcIp)},
                {"dst_ip", record.dstIp == 0 ? "" : ipUtils.ToString(record.dstIp)},
                {"src_port", record.srcPort},
                {"dst_port", record.dstPort},
                {"protocol", record.protocol},
                {"rule_id", record.ruleId},
                {"rule", RuleCode(record.ruleId)},
                {"parameter", GetText(record.parameter, sizeof(record.parameter))},
                {"value", GetText(record.value, sizeof(record.value))},
                {"threat_description", GetText(record.threatDescription, sizeof(record.threatDescription))},
                {"severity", record.severity},
                {"correlated_id", record.correlatedId}};
}

void Server::FillRecord(const json& body, ThreatRecord& record) const{
    function<long long(const string&, long long, long long)> readNumber = [&body](const string& name, long long minValue, long long maxValue) -> long long{
            if (!body[name].is_number_integer()){
                throw runtime_error("Поле " + name + ": ожидалось целое число");
            }
            long long number = body[name];
            if (number < minValue || number > maxValue){
                throw runtime_error("Поле " + name + ": допустимо от " + to_string(minValue) + " до " + to_string(maxValue));
            }
            return number;
        };
    function<string(const string&, string::size_type)> readText = [&body](const string& name, string::size_type fieldSize) -> string{
            if (!body[name].is_string()){
                throw runtime_error("Поле " + name + ": ожидалась строка");
            }
            string text = body[name];
            if (text.size() > fieldSize - 1){
                throw runtime_error("Поле " + name + ": слишком длинное значение");
            }
            return text;
        };
    function<uint32_t(const string&)> readIp = [this, &body](const string& name) -> uint32_t{
        if (!body[name].is_string()){
            throw runtime_error("Поле " + name + ": ожидалась строка");
        }
        string text = body[name];
        return text.empty() ? 0 : ipUtils.ParseOrThrow(text);
    };

    if (body.contains("record_type")){
        record.recordType = uint8_t(readNumber("record_type", 1, 2));
    }
    if (body.contains("timestamp")){
        record.timestamp = uint64_t(readNumber("timestamp", 0, 4102444800LL));
    }
    if (body.contains("device_name")){
        SetText(record.deviceName, sizeof(record.deviceName), readText("device_name", sizeof(record.deviceName)));
    }
    if (body.contains("src_ip")){
        record.srcIp = readIp("src_ip");
    }
    if (body.contains("dst_ip")){
        record.dstIp = readIp("dst_ip");
    }
    if (body.contains("src_port")){
        record.srcPort = uint16_t(readNumber("src_port", 0, 65535));
    }
    if (body.contains("dst_port")){
        record.dstPort = uint16_t(readNumber("dst_port", 0, 65535));
    }
    if (body.contains("protocol")){
        long long protocol = readNumber("protocol", 0, 17);
        if (protocol != 0 && protocol != 1 && protocol != 6 && protocol != 17){
            throw runtime_error("Поле protocol: допустимы 0, 1, 6 или 17");
        }
        record.protocol = uint8_t(protocol);
    }
    if (body.contains("parameter")){
        SetText(record.parameter, sizeof(record.parameter), readText("parameter", sizeof(record.parameter)));
    }
    if (body.contains("value")){
        SetText(record.value, sizeof(record.value), readText("value", sizeof(record.value)));
    }
    if (body.contains("threat_description")){
        SetText(record.threatDescription, sizeof(record.threatDescription), readText("threat_description", sizeof(record.threatDescription)));
    }
    if (body.contains("severity")){
        record.severity = uint8_t(readNumber("severity", 1, 5));
    }
}

void Server::SetupRecordRoutes(){
    http.Get("/api/records", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        string type = request.get_param_value("type");
        string ip = request.get_param_value("ip");
        string severity = request.get_param_value("severity");
        string sortField = request.get_param_value("sort");
        string order = request.get_param_value("order");
        int page = max(1, atoi(request.get_param_value("page").c_str()));
        uint32_t ipFilter = ip.empty() ? 0 : ipUtils.ParseOrThrow(ip);
        int minSeverity = severity.empty() ? 1 : atoi(severity.c_str());

        vector<ThreatRecord> records;
        {
            lock_guard<mutex> lock(dataMutex);
            for (const ThreatRecord& record : storage.ReadAll(*userId)){
                if (record.isDeleted){
                    continue;
                }
                if (!type.empty() && to_string(record.recordType) != type){
                    continue;
                }
                if (!ip.empty() && record.srcIp != ipFilter && record.dstIp != ipFilter){
                    continue;
                }
                if (record.severity < minSeverity){
                    continue;
                }
                records.push_back(record);
            }
        }
        bool descending = order == "desc";
        stable_sort(records.begin(), records.end(), [&](const ThreatRecord& first, const ThreatRecord& second){
            int result = 0;
            if (sortField == "record_type"){
                result = int(first.recordType) - int(second.recordType);
            } else if (sortField == "timestamp"){
                result = first.timestamp < second.timestamp ? -1 : (first.timestamp > second.timestamp ? 1 : 0);
            } else if (sortField == "src_ip"){
                result = first.srcIp < second.srcIp ? -1 : (first.srcIp > second.srcIp ? 1 : 0);
            } else if (sortField == "dst_ip"){
                result = first.dstIp < second.dstIp ? -1 : (first.dstIp > second.dstIp ? 1 : 0);
            } else if (sortField == "dst_port"){
                result = int(first.dstPort) - int(second.dstPort);
            } else if (sortField == "rule"){
                result = int(first.ruleId) - int(second.ruleId);
            } else if (sortField == "severity"){
                result = int(first.severity) - int(second.severity);
            } else if (sortField == "threat_description"){
                result = GetText(first.threatDescription, sizeof(first.threatDescription)) .compare(GetText(second.threatDescription, sizeof(second.threatDescription)));
            } else{
                result = first.id < second.id ? -1 : (first.id > second.id ? 1 : 0);
            }
            return descending ? result > 0 : result < 0;
        });

        int total = int(records.size());
        int pages = max(1, (total + PAGE_SIZE - 1) / PAGE_SIZE);
        page = min(page, pages);
        json items = json::array();
        for (int i = (page - 1) * PAGE_SIZE; i < min(total, page * PAGE_SIZE); ++i){
            items.push_back(RecordToJson(records[i]));
        }
        SendJson(response, json{{"records", items}, {"total", total}, {"page", page}, {"pages", pages}});
    });

    http.Get(R"(/api/records/(\d+))", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        uint32_t id = ParseRecordId(request.matches[1]);
        ThreatRecord record;
        lock_guard<mutex> lock(dataMutex);
        if (!storage.ReadById(*userId, id, record) || record.isDeleted){
            SendError(response, 404, "Запись с ID " + to_string(id) + " не найдена");
            return;
        }
        SendJson(response, RecordToJson(record));
    });

    http.Post("/api/records", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        json body = ReadBody(request);
        if (!body.contains("record_type")){
            throw runtime_error("Поле record_type обязательно");
        }
        ThreatRecord record;
        record.timestamp = uint64_t(time(nullptr));
        FillRecord(body, record);
        lock_guard<mutex> lock(dataMutex);
        uint32_t id = storage.Append(*userId, record);
        SendJson(response, json{{"success", true}, {"id", id}});
    });

    http.Put(R"(/api/records/(\d+))", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        uint32_t id = ParseRecordId(request.matches[1]);
        json body = ReadBody(request);
        lock_guard<mutex> lock(dataMutex);
        ThreatRecord record;
        if (!storage.ReadById(*userId, id, record) || record.isDeleted){
            SendError(response, 404, "Запись с ID " + to_string(id) + " не найдена");
            return;
        }
        FillRecord(body, record);
        storage.Update(*userId, record);
        SendJson(response, json{{"success", true}});
    });

    http.Delete(R"(/api/records/(\d+))", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        uint32_t id = ParseRecordId(request.matches[1]);
        lock_guard<mutex> lock(dataMutex);
        ThreatRecord record;
        if (!storage.ReadById(*userId, id, record) || record.isDeleted){
            SendError(response, 404, "Запись с ID " + to_string(id) + " не найдена");
            return;
        }
        storage.MarkDeleted(*userId, id);
        SendJson(response, json{{"success", true}});
    });
}


json Server::ReportToJson(const AnalysisReport& report) const{
    json events = json::array();
    for (const ThreatRecord& event : report.events){
        events.push_back(RecordToJson(event));
    }
    json problems = json::array();
    for (const ThreatRecord& problem : report.problems){
        problems.push_back(RecordToJson(problem));
    }
    json links = json::array();
    for (const CorrelationLink& link : report.links){
        links.push_back(json{{"port", link.port}, {"event_id", link.eventId}, {"problem_id", link.problemId},
                             {"rule", RuleCode(link.problemRuleId)}, {"explanation", link.explanation}});
    }
    bool found = !report.events.empty() || !report.problems.empty();
    return json{{"found", found},
                {"message", found ? "" : "Записи для адреса не найдены"},
                {"events", events}, {"problems", problems}, {"links", links},
                {"denied", report.deniedCount}, {"dangerous", report.dangerousCount},
                {"max_in_window", report.maxInWindow}, {"serious_problems", report.seriousProblems},
                {"index", report.index}, {"formula", report.formula}, {"verdict", report.verdict}};
}

json Server::RegistryToJson(const Registry& registry) const{
    json records = json::array();
    for (const ThreatRecord& record : registry.records){
        records.push_back(RecordToJson(record));
    }
    return json{{"success", true}, {"count", registry.records.size()}, {"built_at", registry.builtAt}, {"records", records}};
}

void Server::SetupAnalysisRoutes(){
    http.Post("/api/analyze", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        json body = ReadBody(request);
        if (!body.contains("ip") || !body["ip"].is_string()){
            throw runtime_error("Укажите IP-адрес устройства");
        }
        uint32_t deviceIp = ipUtils.ParseOrThrow(body["ip"]);
        Correlator correlator;
        lock_guard<mutex> lock(dataMutex);
        AnalysisReport report = correlator.Analyze(storage.ReadAll(*userId), deviceIp);
        for (const ThreatRecord& problem : report.changedProblems){
            storage.Update(*userId, problem);
        }
        SendJson(response, ReportToJson(report));
    });

    http.Post("/api/threats", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        lock_guard<mutex> lock(dataMutex);
        vector<ThreatRecord> selected;
        for (const ThreatRecord& record : storage.ReadAll(*userId)){
            if (!record.isDeleted && record.severity >= 4){
                selected.push_back(record);
            }
        }
        Registry& registry = registries[*userId];
        registry = {std::move(selected), uint64_t(time(nullptr))};
        json result = RegistryToJson(registry);
        result["message"] = "Реестр сформирован, записей: " + to_string(registry.records.size());
        SendJson(response, result);
    });

    http.Get("/api/threats", [this](const httplib::Request& request, httplib::Response& response){
        auto userId = CheckToken(request, response);
        if (!userId){
            return;
        }
        lock_guard<mutex> lock(dataMutex);
        auto it = registries.find(*userId);
        if (it == registries.end()){
            SendError(response, 404, "Реестр не сформирован");
            return;
        }
        SendJson(response, RegistryToJson(it->second));
    });
}

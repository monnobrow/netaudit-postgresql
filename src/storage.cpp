#include "storage.h"
#include <stdexcept>
#include "utils/hash.h"
#include "utils/ip_utils.h"

using namespace std;

namespace {
using QueryResult = unique_ptr<PGresult, decltype(&PQclear)>;

QueryResult Execute(PGconn* connection, const string& sql, const vector<string>& values = {}){
    vector<const char*> parameters;
    parameters.reserve(values.size());
    for (const string& value : values){
        if (value.find('\0') != string::npos){
            throw runtime_error("Текст содержит недопустимый нулевой символ");
        }
        parameters.push_back(value.c_str());
    }

    QueryResult result(PQexecParams(connection, sql.c_str(), int(parameters.size()), nullptr, parameters.data(), nullptr, nullptr, 0), PQclear);
    if (!result || (PQresultStatus(result.get()) != PGRES_TUPLES_OK && PQresultStatus(result.get()) != PGRES_COMMAND_OK)){
        throw DatabaseError("Не удалось выполнить операцию с PostgreSQL");
    }
    return result;
}

const char* Value(const QueryResult& result, int row, int column){
    return PQgetvalue(result.get(), row, column);
}

vector<string> RecordValues(int userId, const ThreatRecord& record){
    IpUtils ip;
    return {
        to_string(record.recordType), to_string(record.timestamp),
        GetText(record.deviceName, sizeof(record.deviceName)),
        record.srcIp == 0 ? "" : ip.ToString(record.srcIp),
        record.dstIp == 0 ? "" : ip.ToString(record.dstIp),
        to_string(record.srcPort), to_string(record.dstPort),
        to_string(record.protocol), to_string(record.ruleId),
        GetText(record.parameter, sizeof(record.parameter)),
        GetText(record.value, sizeof(record.value)),
        GetText(record.threatDescription, sizeof(record.threatDescription)),
        to_string(record.severity), to_string(record.correlatedId),
        record.isDeleted ? "true" : "false", to_string(userId)
    };
}

ThreatRecord ReadRecord(const QueryResult& result, int row){
    ThreatRecord record;
    record.id = uint32_t(stoul(Value(result, row, 0)));
    record.recordType = uint8_t(stoul(Value(result, row, 1)));
    record.timestamp = stoull(Value(result, row, 2));
    SetText(record.deviceName, sizeof(record.deviceName), Value(result, row, 3));
    IpUtils ip;
    const string source = Value(result, row, 4);
    const string destination = Value(result, row, 5);
    record.srcIp = source.empty() ? 0 : ip.ParseOrThrow(source);
    record.dstIp = destination.empty() ? 0 : ip.ParseOrThrow(destination);
    record.srcPort = uint16_t(stoul(Value(result, row, 6)));
    record.dstPort = uint16_t(stoul(Value(result, row, 7)));
    record.protocol = uint8_t(stoul(Value(result, row, 8)));
    record.ruleId = uint8_t(stoul(Value(result, row, 9)));
    SetText(record.parameter, sizeof(record.parameter), Value(result, row, 10));
    SetText(record.value, sizeof(record.value), Value(result, row, 11));
    SetText(record.threatDescription, sizeof(record.threatDescription), Value(result, row, 12));
    record.severity = uint8_t(stoul(Value(result, row, 13)));
    record.correlatedId = uint32_t(stoul(Value(result, row, 14)));
    record.isDeleted = string(Value(result, row, 15)) == "t";
    return record;
}

void ReadHex(const string& text, uint8_t* bytes, string::size_type size){
    if (text.size() != 2 * size){
        throw runtime_error("Некорректный формат данных учётной записи");
    }
    for (string::size_type i = 0; i < size; ++i){
        bytes[i] = uint8_t(stoul(text.substr(2 * i, 2), nullptr, 16));
    }
}
}

Storage::Storage(): connection(PQconnectdb(""), PQfinish){
    if (!connection || PQstatus(connection.get()) != CONNECTION_OK){
        throw runtime_error("Не удалось подключиться к PostgreSQL: " + string(connection ? PQerrorMessage(connection.get()) : "нет соединения"));
    }
    Execute(connection.get(), "SELECT user_id FROM audit_records LIMIT 0");
}

uint32_t Storage::InsertRecord(int userId, const ThreatRecord& record){
    QueryResult result = Execute(connection.get(), UPSERT_DEVICE + R"SQL(
        INSERT INTO audit_records (record_type, occurred_at, device_id, src_ip, dst_ip, src_port,
                                   dst_port, protocol_id, rule_id, parameter, value, threat_description,
                                   severity, correlated_id, is_deleted, user_id)
        VALUES ($1::int, to_timestamp($2::double precision) AT TIME ZONE 'UTC', (SELECT id FROM device),
                NULLIF($4, ''), NULLIF($5, ''), $6::int, $7::int, NULLIF($8::int, 0),
                NULLIF($9::int, 0), $10, $11, $12, $13::int, NULLIF($14::int, 0), $15::boolean, $16::int)
        RETURNING id
    )SQL", RecordValues(userId, record));
    return uint32_t(stoul(Value(result, 0, 0)));
}

uint32_t Storage::Append(int userId, const ThreatRecord& record){
    lock_guard<mutex> lock(connectionMutex);
    return InsertRecord(userId, record);
}

void Storage::AppendBatch(int userId, const vector<ThreatRecord>& first, const vector<ThreatRecord>& second){
    lock_guard<mutex> lock(connectionMutex);
    Execute(connection.get(), "BEGIN");
    try{
        for (const ThreatRecord& record : first){
            InsertRecord(userId, record);
        }
        for (const ThreatRecord& record : second){
            InsertRecord(userId, record);
        }
        Execute(connection.get(), "COMMIT");
    } catch (...){
        QueryResult rollback(PQexec(connection.get(), "ROLLBACK"), PQclear);
        throw;
    }
}

bool Storage::ReadById(int userId, uint32_t id, ThreatRecord& record) const{
    lock_guard<mutex> lock(connectionMutex);
    QueryResult result = Execute(connection.get(), SELECT_RECORDS + " WHERE a.id = $1::bigint AND a.user_id = $2",
                          {to_string(id), to_string(userId)});
    if (PQntuples(result.get()) == 0){
        return false;
    }
    record = ReadRecord(result, 0);
    return true;
}

vector<ThreatRecord> Storage::ReadAll(int userId) const{
    lock_guard<mutex> lock(connectionMutex);
    QueryResult result = Execute(connection.get(), SELECT_RECORDS + " WHERE a.user_id = $1 ORDER BY a.id", {to_string(userId)});
    vector<ThreatRecord> records;
    records.reserve(PQntuples(result.get()));
    for (int row = 0; row < PQntuples(result.get()); ++row){
        records.push_back(ReadRecord(result, row));
    }
    return records;
}

void Storage::Update(int userId, const ThreatRecord& record){
    lock_guard<mutex> lock(connectionMutex);
    vector<string> values = RecordValues(userId, record);
    values.push_back(to_string(record.id));
    QueryResult result = Execute(connection.get(), UPSERT_DEVICE + R"SQL(
        UPDATE audit_records SET record_type = $1::int,
               occurred_at = to_timestamp($2::double precision) AT TIME ZONE 'UTC',
               device_id = (SELECT id FROM device), src_ip = NULLIF($4, ''), dst_ip = NULLIF($5, ''),
               src_port = $6::int, dst_port = $7::int, protocol_id = NULLIF($8::int, 0),
               rule_id = NULLIF($9::int, 0), parameter = $10, value = $11, threat_description = $12,
               severity = $13::int, correlated_id = NULLIF($14::int, 0), is_deleted = $15::boolean
         WHERE user_id = $16 AND id = $17::bigint AND NOT is_deleted
         RETURNING id
    )SQL", values);
    if (PQntuples(result.get()) == 0){
        throw runtime_error("Запись с ID " + to_string(record.id) + " не найдена");
    }
}

void Storage::MarkDeleted(int userId, uint32_t id){
    lock_guard<mutex> lock(connectionMutex);
    QueryResult result = Execute(connection.get(), "UPDATE audit_records SET is_deleted = TRUE WHERE id = $1::bigint AND user_id = $2 AND NOT is_deleted RETURNING id",
        {to_string(id), to_string(userId)});
    if (PQntuples(result.get()) == 0){
        throw runtime_error("Запись с ID " + to_string(id) + " не найдена");
    }
}

bool Storage::HasUser() const{
    lock_guard<mutex> lock(connectionMutex);
    return PQntuples(Execute(connection.get(), "SELECT id FROM users LIMIT 1").get()) != 0;
}

void Storage::SaveUser(const UserRecord& user){
    lock_guard<mutex> lock(connectionMutex);
    Sha256 sha;
    QueryResult result = Execute(connection.get(), R"SQL(
        INSERT INTO users (login, salt, password_hash) VALUES ($1,$2,$3)
        ON CONFLICT (login) DO NOTHING RETURNING id
    )SQL", {user.login,
            sha.ToHex(vector<uint8_t>(user.salt, user.salt + sizeof(user.salt))),
            sha.ToHex(vector<uint8_t>(user.hash, user.hash + sizeof(user.hash)))});
    if (PQntuples(result.get()) == 0){
        throw logic_error("Этот логин уже занят");
    }
}

optional<UserRecord> Storage::LoadUser(const string& login) const{
    lock_guard<mutex> lock(connectionMutex);
    auto result = Execute(connection.get(),
        "SELECT id, salt, password_hash FROM users WHERE login = $1", {login});
    if (!PQntuples(result.get())) return nullopt;
    UserRecord user{};
    user.id = stoi(Value(result, 0, 0));
    ReadHex(Value(result, 0, 1), user.salt, sizeof(user.salt));
    ReadHex(Value(result, 0, 2), user.hash, sizeof(user.hash));
    return user;
}

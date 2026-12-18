#pragma once
#include <cstdint>
#include <memory>
#include <optional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>
#include <libpq-fe.h>
#include "record.h"

using namespace std;

struct UserRecord {
    int id = 0;
    string login;
    uint8_t salt[32]{};
    uint8_t hash[32]{};
};

class DatabaseError : public runtime_error {
public:
    using runtime_error::runtime_error;
};

class Storage{
private:
    const string SELECT_RECORDS = R"SQL(
        SELECT a.id, a.record_type, EXTRACT(EPOCH FROM a.occurred_at)::bigint,
               COALESCE(d.name, ''), COALESCE(a.src_ip, ''), COALESCE(a.dst_ip, ''),
               a.src_port, a.dst_port, COALESCE(a.protocol_id, 0), COALESCE(a.rule_id, 0),
               a.parameter, a.value, a.threat_description, a.severity,
               COALESCE(a.correlated_id, 0), a.is_deleted
          FROM audit_records a
          LEFT JOIN devices d ON d.id = a.device_id
    )SQL";

    const string UPSERT_DEVICE = R"SQL(
        WITH device AS (
            INSERT INTO devices (user_id, name) SELECT $16::int, $3::text WHERE $3 <> ''
            ON CONFLICT (user_id, name) DO UPDATE SET name = EXCLUDED.name
            RETURNING id
        )
    )SQL";

    unique_ptr<PGconn, decltype(&PQfinish)> connection;
    mutable mutex connectionMutex;

    uint32_t InsertRecord(int userId, const ThreatRecord& record);

public:
    Storage();
    uint32_t Append(int userId, const ThreatRecord& record);
    void AppendBatch(int userId, const vector<ThreatRecord>& first, const vector<ThreatRecord>& second = {});
    bool ReadById(int userId, uint32_t id, ThreatRecord& record) const;
    vector<ThreatRecord> ReadAll(int userId) const;
    void Update(int userId, const ThreatRecord& record);
    void MarkDeleted(int userId, uint32_t id);
    bool HasUser() const;
    void SaveUser(const UserRecord& user);
    optional<UserRecord> LoadUser(const string& login) const;
};

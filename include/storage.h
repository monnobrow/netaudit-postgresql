#pragma once
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>
#include <libpq-fe.h>
#include "record.h"

using namespace std;

class UserRecord{
public:
    char login[32]{};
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
            INSERT INTO devices (name) SELECT $3::text WHERE $3 <> ''
            ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
            RETURNING id
        )
    )SQL";

    unique_ptr<PGconn, decltype(&PQfinish)> connection;
    mutable mutex connectionMutex;

    uint32_t InsertRecord(const ThreatRecord& record);

public:
    Storage();
    uint32_t Append(const ThreatRecord& record);
    void AppendBatch(const vector<ThreatRecord>& first, const vector<ThreatRecord>& second = {});
    bool ReadById(uint32_t id, ThreatRecord& record) const;
    vector<ThreatRecord> ReadAll() const;
    void Update(const ThreatRecord& record);
    void MarkDeleted(uint32_t id);
    bool HasUser() const;
    void SaveUser(const UserRecord& user);
    UserRecord LoadUser() const;
};

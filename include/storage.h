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
    static string LoadQuery(const string& filename);
    struct Queries {
        string checkSchema = LoadQuery("check_schema.sql");
        string begin = LoadQuery("begin.sql");
        string commit = LoadQuery("commit.sql");
        string rollback = LoadQuery("rollback.sql");
        string insertRecord = LoadQuery("insert_record.sql");
        string readById = LoadQuery("read_by_id.sql");
        string readAll = LoadQuery("read_all.sql");
        string updateRecord = LoadQuery("update_record.sql");
        string markDeleted = LoadQuery("mark_deleted.sql");
        string hasUser = LoadQuery("has_user.sql");
        string saveUser = LoadQuery("save_user.sql");
        string loadUser = LoadQuery("load_user.sql");
    };
    const Queries queries;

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

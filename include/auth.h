#pragma once
#include <map>
#include <mutex>
#include <string>
#include <vector>
#include "storage.h"

using namespace std;

class Auth{
private:
    Storage& storage;
    map<string, int> sessions;
    mutex sessionsMutex;
    vector<uint8_t> HashPassword(const uint8_t* salt, const string& password) const;
    vector<uint8_t> RandomBytes(vector<uint8_t>::size_type count) const;
    void CheckLogin(const string& login) const;

public:
    explicit Auth(Storage& storage);
    bool HasUser() const;
    void Register(const string& login, const string& password);
    string Login(const string& login, const string& password);
    optional<int> CurrentUserId(const string& token);
    void Logout(const string& token);
};

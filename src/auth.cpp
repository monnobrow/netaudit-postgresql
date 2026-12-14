#include "auth.h"
#include <cstring>
#include <random>
#include <stdexcept>
#include "utils/hash.h"

using namespace std;

Auth::Auth(Storage& storage): storage(storage) {}

bool Auth::HasUser() const{
    return storage.HasUser();
}

void Auth::CheckLogin(const string& login) const{
    if (login.size() < 3 || login.size() > 31){
        throw runtime_error("Логин должен содержать от 3 до 31 символа");
    }
    for (char curChar : login){
        bool isLetter = (curChar >= 'a' && curChar <= 'z') || (curChar >= 'A' && curChar <= 'Z');
        bool isDigit = curChar >= '0' && curChar <= '9';
        if (!isLetter && !isDigit && curChar != '_'){
            throw runtime_error("В логине допустимы латинские буквы, цифры и _");
        }
    }
}

vector<uint8_t> Auth::RandomBytes(vector<uint8_t>::size_type count) const{
    random_device device;
    vector<uint8_t> bytes;
    for (vector<uint8_t>::size_type i = 0; i < count; ++i){
        bytes.push_back(uint8_t(device() & 255));
    }
    return bytes;
}

vector<uint8_t> Auth::HashPassword(const uint8_t* salt, const string& password) const{
    vector<uint8_t> data(salt, salt + 32);
    data.insert(data.end(), password.begin(), password.end());
    Sha256 sha;
    return sha.Hash(data);
}

void Auth::Register(const string& login, const string& password){
    if (storage.HasUser()){
        throw runtime_error("Учётная запись уже создана");
    }
    CheckLogin(login);
    if (password.size() < 8){
        throw runtime_error("Пароль должен быть не короче 8 символов");
    }
    UserRecord user;
    memcpy(user.login, login.data(), login.size());
    vector<uint8_t> salt = RandomBytes(32);
    memcpy(user.salt, salt.data(), 32);
    vector<uint8_t> hash = HashPassword(user.salt, password);
    memcpy(user.hash, hash.data(), 32);
    storage.SaveUser(user);
}

string Auth::Login(const string& login, const string& password){
    if (!storage.HasUser()){
        throw invalid_argument("Неверные учётные данные");
    }
    UserRecord user = storage.LoadUser();
    string savedLogin = GetText(user.login, sizeof(user.login));
    vector<uint8_t> hash = HashPassword(user.salt, password);
    uint8_t difference = 0;
    for (int i = 0; i < 32; ++i){
        difference |= uint8_t(hash[i] ^ user.hash[i]);
    }
    if (login != savedLogin || difference != 0){
        throw invalid_argument("Неверные учётные данные");
    }
    Sha256 sha;
    string token = sha.ToHex(RandomBytes(16));
    lock_guard<mutex> lock(sessionsMutex);
    sessions[token] = login;
    return token;
}

bool Auth::IsValid(const string& token){
    lock_guard<mutex> lock(sessionsMutex);
    return sessions.find(token) != sessions.end();
}

void Auth::Logout(const string& token){
    lock_guard<mutex> lock(sessionsMutex);
    sessions.erase(token);
}

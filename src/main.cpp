#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include "auth.h"
#include "server.h"
#include "storage.h"

using namespace std;

int main(){
    try{
        Storage storage;
        Auth auth(storage);
        Server server(storage, auth);
        cout << "NetAudit запущен: https://localhost:8080\n";
        cout << "Остановка: Ctrl+C\n";
        const char* host = getenv("NETAUDIT_BIND");
        server.Run(host ? host : "127.0.0.1", 8080);
    } catch (const exception& error){
        cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}

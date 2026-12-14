#include <iostream>
#include "utils/hash.h"

using namespace std;

int main(){
    Sha256 sha;
    const string expectedAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const string expectedEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    string abc = sha.ToHex(sha.Hash(string("abc")));
    string empty = sha.ToHex(sha.Hash(string("")));
    if (abc != expectedAbc || empty != expectedEmpty){
        cerr << "SHA-256 не совпадает с эталоном\n";
        return 1;
    }
    cout << "SHA-256 совпадает с эталоном FIPS 180-4\n";
    return 0;
}

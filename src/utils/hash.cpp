#include "utils/hash.h"

using namespace std;

void Sha256::Reset(){
    state[0] = 0x6a09e667;
    state[1] = 0xbb67ae85;
    state[2] = 0x3c6ef372;
    state[3] = 0xa54ff53a;
    state[4] = 0x510e527f;
    state[5] = 0x9b05688c;
    state[6] = 0x1f83d9ab;
    state[7] = 0x5be0cd19;
}

uint32_t Sha256::RotateRight(uint32_t value, int bits) const{
    return (value >> bits) | (value << (32 - bits));
}

void Sha256::ProcessBlock(const uint8_t* block){
    uint32_t words[64];
    for (int i = 0; i < 16; ++i){
        words[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
                   (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i){
        uint32_t s0 = RotateRight(words[i - 15], 7) ^ RotateRight(words[i - 15], 18) ^ (words[i - 15] >> 3);
        uint32_t s1 = RotateRight(words[i - 2], 17) ^ RotateRight(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i){
        uint32_t sum1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t temp1 = h + sum1 + choose + SHA256_ROUND_CONSTANTS[i] + words[i];
        uint32_t sum0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
        uint32_t major = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = sum0 + major;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

vector<uint8_t> Sha256::Hash(const vector<uint8_t>& data){
    Reset();
    vector<uint8_t> message = data;
    uint64_t bitLength = uint64_t(data.size()) * 8;
    message.push_back(0x80);
    while (message.size() % 64 != 56){
        message.push_back(0);
    }
    for (int i = 7; i >= 0; --i){
        message.push_back(uint8_t(bitLength >> (i * 8)));
    }
    for (vector<uint8_t>::size_type pos = 0; pos < message.size(); pos += 64){
        ProcessBlock(&message[pos]);
    }
    vector<uint8_t> digest;
    for (int i = 0; i < 8; ++i){
        digest.push_back(uint8_t(state[i] >> 24));
        digest.push_back(uint8_t(state[i] >> 16));
        digest.push_back(uint8_t(state[i] >> 8));
        digest.push_back(uint8_t(state[i]));
    }
    return digest;
}

vector<uint8_t> Sha256::Hash(const string& text){
    return Hash(vector<uint8_t>(text.begin(), text.end()));
}

string Sha256::ToHex(const vector<uint8_t>& bytes) const{
    const char* digits = "0123456789abcdef";
    string hex;
    for (uint8_t byte : bytes){
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 15]);
    }
    return hex;
}

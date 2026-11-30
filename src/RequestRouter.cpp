#include "RequestRouter.h"
#include <openssl/rand.h>
#include <argon2.h>
#include <nlohmann/json.hpp>
#include <stdexcept>
using namespace std;

//Generates a random UUIDv4 password
static string generatePassword() {
    unsigned char bytes[16];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) throw runtime_error("Could not generate password");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const char* hex = "0123456789abcdef";
    string password;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) password += '-';
        password += hex[bytes[i] >> 4];
        password += hex[bytes[i] & 15];
    }
    return password;
}

//Hashes the password with Argon2id and a random salt
static string hashPassword(const string& password) {
    unsigned char salt[16];
    char hash[256];
    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        argon2id_hash_encoded(2, 19456, 1, password.data(), password.size(),
            salt, sizeof(salt), 32, hash, sizeof(hash)) != ARGON2_OK) {
        throw runtime_error("Could not hash password");
    }
    return hash;
}

RequestRouter::RequestRouter(const KeyManager& manager,
                             const JwtService& service)
    : keyManager(manager), jwtService(service) {
}

HttpResponse RequestRouter::handleRequest(const HttpRequest& request) const {
    //This removes the query string so that only the endpoint path remains
    string path = request.target;
    size_t questionMark = path.find('?');

    if (questionMark != string::npos) {
        path = path.substr(0, questionMark);
    }

    //This handles the standard JWKS endpoint
    if (path == "/.well-known/jwks.json") {
        if (request.method != "GET") {
            return {405, "application/json",
                    "{\"error\":\"method_not_allowed\"}"};
        }

        //Kid filter is optional, empty means return all valid keys
        string wantedKid = getQueryValue(request.target, "kid");
        return {200, "application/json", keyManager.getJWKS(wantedKid)};
    }

    //This handles user registration
    if (path == "/register") {
        if (request.method != "POST") return {405, "application/json", "{}"};
        auto data = nlohmann::json::parse(request.body, nullptr, false);
        if (!data.is_object() || !data.contains("username") || !data.contains("email") ||
            !data["username"].is_string() || !data["email"].is_string()) {
            return {400, "application/json", "{}"};
        }
        string username = data["username"];
        string email = data["email"];
        if (username.empty() || email.empty() || username.find('\0') != string::npos ||
            email.find('\0') != string::npos) return {400, "application/json", "{}"};
        string password = generatePassword();
        if (!keyManager.registerUser(username, email, hashPassword(password))) {
            return {409, "application/json", "{}"};
        }
        return {201, "application/json", nlohmann::json{{"password", password}}.dump()};
    }

    //This handles the fake authentication endpoint
    if (path == "/auth") {
        if (request.method != "POST") {
            return {405, "application/json",
                    "{\"error\":\"method_not_allowed\"}"};
        }

        //Check if client requested an expired token
        bool wantsExpiredToken =
            hasQueryParameter(request.target, "expired");
            
        string token = jwtService.createToken(wantsExpiredToken);
        string username;
        auto data = nlohmann::json::parse(request.body, nullptr, false);
        if (data.is_object() && data.contains("username") && data["username"].is_string()) {
            username = data["username"];
        }
        keyManager.logAuth(request.ip, username);
        return {200, "text/plain", token};
    }

    //Any path not listed above does not exist
    return {404, "application/json", "{\"error\":\"not_found\"}"};
}

bool RequestRouter::hasQueryParameter(const string& target,
                                      const string& name) {
    size_t questionMark = target.find('?');

    if (questionMark == string::npos) {
        return false;
    }

    //Start parsing the query string after the question mark
    size_t start = questionMark + 1;

    while (start <= target.length()) {
        size_t end = target.find('&', start);
        string item = target.substr(start, end - start);
        size_t equals = item.find('=');
        string itemName = item.substr(0, equals);

        if (itemName == name) {
            return true;
        }

        if (end == string::npos) {
            break;
        }

        start = end + 1;
    }

    return false;
}

//This retrieves the value of a query parameter by name
string RequestRouter::getQueryValue(const string& target,
                                    const string& name) {
    size_t questionMark = target.find('?');

    if (questionMark == string::npos) {
        return "";
    }

    size_t start = questionMark + 1;

    while (start <= target.length()) {
        size_t end = target.find('&', start);
        string item = target.substr(start, end - start);
        size_t equals = item.find('=');
        string itemName = item.substr(0, equals);

        if (itemName == name && equals != string::npos) {
            return item.substr(equals + 1);
        }

        if (end == string::npos) {
            break;
        }

        start = end + 1;
    }

    return "";
}

#pragma once
#include <string>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <iostream>

class ClientManager {
private:
    std::string username;
    std::string uuid;
    std::string privateKeyBase64;
    bool registered;

    const std::string infoFile = "my.info";

    bool fileExists(const std::string& filename);

public:
    ClientManager();

    bool isRegistered() const;
    const std::string& getUsername() const;
    const std::string& getUUID() const;
    const std::string& getPrivateKey() const;

    void saveClientInfo(const std::string& username, const std::string& uuid, const std::string& privateKey);
};


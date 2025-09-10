// Menu.h
#pragma once

#include <unordered_map>
#include <string>
#include <vector>
#include "ClientManager.h"
#include "CryptoManager.h"
#include "NetworkClient.h"

class Menu {
public:
    Menu(ClientManager& clientMgr, CryptoManager& cryptoMgr, NetworkClient& netClient);

    bool performRegistration();
    bool performClientsListRequest();
    bool performPublicKeyRequest();
    bool performRetrieveMessages();
    bool performSendTextMessage();
    bool performSymmetricKeyRequest();  
    bool performSendSymmetricKey();

private:
    ClientManager& clientManager;
    CryptoManager& cryptoManager;
    NetworkClient& networkClient;

    // Map: client ID (hex string) -> client name (for user-friendly display)
    std::unordered_map<std::string, std::string> userMap;

    // Map for storing public keys: client ID (hex string) -> public key (binary vector)
    std::unordered_map<std::string, std::vector<uint8_t>> publicKeyMap;

    // Helper to get a user-friendly name for a given client ID
    std::string getUserNameById(const std::string& userIdHex) const {
        auto it = userMap.find(userIdHex);
        return (it != userMap.end()) ? it->second : userIdHex;
    }
};






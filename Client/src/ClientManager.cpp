// ClientManager.cpp
// This file implements the ClientManager class, which is responsible for loading and saving
// client information (username, UUID, and private key) to a file (infoFile).

#include "ClientManager.h"
#include <fstream>
#include <iostream>
#include <filesystem>

/**
 * @brief Constructs a ClientManager object.
 *
 * Attempts to load client information from the file specified by 'infoFile'. If the file exists and
 * contains valid data, the client is marked as registered.
 */
ClientManager::ClientManager() : registered(false) {
    if (fileExists(infoFile)) {
        std::ifstream file(infoFile);
        if (file.is_open()) {
            // Read username, UUID, and private key (Base64 encoded) from the file.
            std::getline(file, username);
            std::getline(file, uuid);
            std::getline(file, privateKeyBase64);

            // Check if all fields are non-empty.
            if (!username.empty() && !uuid.empty() && !privateKeyBase64.empty()) {
                registered = true;
                std::cout << "Client loaded from file. Username: " << username << std::endl;
            }
            else {
                std::cerr << "Invalid content in " << infoFile << std::endl;
            }
            file.close();
        }
        else {
            std::cerr << "Error opening " << infoFile << std::endl;
        }
    }
    else {
        std::cout << infoFile << " not found. Client not registered yet." << std::endl;
    }
}

/**
 * @brief Checks if the specified file exists.
 *
 * @param filename The name of the file to check.
 * @return true if the file exists; otherwise, false.
 */
bool ClientManager::fileExists(const std::string& filename) {
    return std::filesystem::exists(filename);
}

/**
 * @brief Returns whether the client is registered.
 *
 * @return true if the client is registered; otherwise, false.
 */
bool ClientManager::isRegistered() const {
    return registered;
}

/**
 * @brief Retrieves the client's username.
 *
 * @return A constant reference to the client's username.
 */
const std::string& ClientManager::getUsername() const {
    return username;
}

/**
 * @brief Retrieves the client's UUID.
 *
 * @return A constant reference to the client's UUID.
 */
const std::string& ClientManager::getUUID() const {
    return uuid;
}

/**
 * @brief Retrieves the client's private key (Base64 encoded).
 *
 * @return A constant reference to the client's private key.
 */
const std::string& ClientManager::getPrivateKey() const {
    return privateKeyBase64;
}

/**
 * @brief Saves the client's information to a file and updates the in-memory data.
 *
 * The file is written with the following format:
 *   username (first line)
 *   UUID (second line)
 *   private key (Base64 encoded, third line)
 *
 * @param username The client's username.
 * @param uuid The client's UUID.
 * @param privateKey The client's private key in Base64 encoding.
 */
void ClientManager::saveClientInfo(const std::string& username, const std::string& uuid, const std::string& privateKey) {
    std::ofstream file(infoFile);
    if (file.is_open()) {
        file << username << std::endl;
        file << uuid << std::endl;
        file << privateKey << std::endl;
        file.close();

        // Update class members
        this->username = username;
        this->uuid = uuid;
        this->privateKeyBase64 = privateKey;
        this->registered = true;

        std::cout << "Client info saved successfully." << std::endl;
    }
    else {
        std::cerr << "Error writing to " << infoFile << std::endl;
    }
}

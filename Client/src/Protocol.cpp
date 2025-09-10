// Protocol.cpp
#include "Protocol.h"
#include <cstring>      // for memcpy
#include <stdexcept>    // for runtime_error
#include <vector>
#include <string>
#include <cstdint>

// Helper function: Appends a uint32_t value to a vector in little-endian format.
static void appendUint32ToVector(std::vector<uint8_t>& vec, uint32_t value) {
    vec.push_back(static_cast<uint8_t>(value & 0xFF));
    vec.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    vec.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
    vec.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
}

// Builds a registration request payload containing the username and public RSA key.
// Payload layout: [255 bytes for username (null-terminated)] + [160 bytes for public key] = 415 bytes total.
std::vector<uint8_t> Protocol::buildRegistrationRequest(const std::string& username, const std::vector<uint8_t>& publicKey) {
    const size_t usernameFieldSize = 255;
    const size_t publicKeyFieldSize = 160;
    const size_t totalPayloadSize = usernameFieldSize + publicKeyFieldSize; // 415 bytes

    // Create a payload vector initialized with zeros.
    std::vector<uint8_t> payload(totalPayloadSize, 0);

    // Truncate username if its length exceeds usernameFieldSize - 1 to allow for a null terminator.
    size_t usernameLength = username.size();
    if (usernameLength > usernameFieldSize - 1)
        usernameLength = usernameFieldSize - 1;

    // Copy the username into the payload and ensure null-termination.
    std::memcpy(payload.data(), username.c_str(), usernameLength);
    payload[usernameLength] = '\0';

    // Validate the public key size.
    if (publicKey.size() != publicKeyFieldSize)
        throw std::runtime_error("Public key must be exactly 160 bytes.");

    // Copy the public key into the payload at offset 255.
    std::memcpy(payload.data() + usernameFieldSize, publicKey.data(), publicKeyFieldSize);

    return payload;
}

// Builds an empty payload for requesting the clients list.
std::vector<uint8_t> Protocol::buildClientsListRequest() {
    return std::vector<uint8_t>();
}

// Builds a payload containing the UUID (16 bytes) of the target client whose public key is requested.
std::vector<uint8_t> Protocol::buildPublicKeyRequest(const std::vector<uint8_t>& targetUUID) {
    if (targetUUID.size() != 16)
        throw std::runtime_error("UUID must be exactly 16 bytes.");
    return targetUUID;
}

// Builds a payload for requesting a symmetric (AES) key from another client.
// The payload is simply the 16-byte UUID of the target client.
std::vector<uint8_t> Protocol::buildSymmetricKeyRequest(const std::vector<uint8_t>& targetUUID) {
    if (targetUUID.size() != 16)
        throw std::runtime_error("UUID must be exactly 16 bytes.");
    return targetUUID;
}

// Builds a payload for sending an encrypted AES key to a specific client.
// Payload format: [16 bytes target UUID] + [4 bytes encrypted AES key size (little-endian)] + [encrypted AES key bytes].
std::vector<uint8_t> Protocol::buildSendAESKeyRequest(const std::vector<uint8_t>& targetUUID, const std::vector<uint8_t>& encryptedAESKey) {
    if (targetUUID.size() != 16)
        throw std::runtime_error("UUID must be exactly 16 bytes.");

    std::vector<uint8_t> payload(targetUUID);  // Start with target UUID.
    appendUint32ToVector(payload, static_cast<uint32_t>(encryptedAESKey.size()));
    payload.insert(payload.end(), encryptedAESKey.begin(), encryptedAESKey.end());
    return payload;
}

// Builds a payload for sending an encrypted text message to a client.
// Payload format: [16 bytes target UUID] + [1 byte message type] + [4 bytes message content size (little-endian)] + [message content bytes].
std::vector<uint8_t> Protocol::buildSendMessageRequest(const std::vector<uint8_t>& targetUUID, uint8_t messageType, const std::vector<uint8_t>& messageContent) {
    if (targetUUID.size() != 16)
        throw std::runtime_error("UUID must be exactly 16 bytes.");

    std::vector<uint8_t> payload(targetUUID);  // Start with target UUID.
    payload.push_back(messageType);
    appendUint32ToVector(payload, static_cast<uint32_t>(messageContent.size()));
    payload.insert(payload.end(), messageContent.begin(), messageContent.end());
    return payload;
}

// Builds an empty payload for retrieving waiting messages from the server.
std::vector<uint8_t> Protocol::buildRetrieveMessagesRequest() {
    return std::vector<uint8_t>();
}


// Converts a hexadecimal string to a vector of bytes.
// Throws an exception if the hex string length is not even.
std::vector<uint8_t> Protocol::hexToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    if (hex.length() % 2 != 0)
        throw std::runtime_error("Hex string has an invalid length.");

    bytes.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.length(); i += 2) {
        uint8_t byte = static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

// Converts a vector of bytes to its hexadecimal string representation.
std::string Protocol::bytesToHex(const std::vector<uint8_t>& bytes) {
    const char hexChars[] = "0123456789abcdef";
    std::string hexStr;
    hexStr.reserve(bytes.size() * 2);

    for (uint8_t byte : bytes) {
        hexStr.push_back(hexChars[(byte & 0xF0) >> 4]);
        hexStr.push_back(hexChars[byte & 0x0F]);
    }

    return hexStr;
}







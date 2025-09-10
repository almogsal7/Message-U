// Protocol.h
#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <stdexcept>

class Protocol {
public:
    // Request Codes
    enum RequestCode : uint16_t {
        REGISTER = 600,
        CLIENTS_LIST = 601,
        PUBLIC_KEY = 602,
        SEND_MESSAGE = 603,
        RETRIEVE_MESSAGES = 604
    };

    // Special Requests (internal codes)
    enum SpecialRequestCode : uint16_t {
        SYMMETRIC_KEY_REQUEST = 151,
        SEND_AES_KEY = 152,
    };

    // Message Types
    enum MessageType : uint8_t {
        REQUEST_SYMMETRIC_KEY = 1,
        SEND_SYM_KEY = 2,
        TEXT_MESSAGE = 3,
    };

    // Requests Building Methods
    static std::vector<uint8_t> buildRegistrationRequest(const std::string& username, const std::vector<uint8_t>& publicKey);
    static std::vector<uint8_t> buildClientsListRequest();
    static std::vector<uint8_t> buildPublicKeyRequest(const std::vector<uint8_t>& targetUUID);
    static std::vector<uint8_t> buildSymmetricKeyRequest(const std::vector<uint8_t>& targetUUID);
    static std::vector<uint8_t> buildSendAESKeyRequest(const std::vector<uint8_t>& targetUUID, const std::vector<uint8_t>& encryptedAESKey);
    static std::vector<uint8_t> buildSendMessageRequest(const std::vector<uint8_t>& targetUUID, uint8_t messageType, const std::vector<uint8_t>& messageContent);
    static std::vector<uint8_t> buildRetrieveMessagesRequest();
    // Converts hexadecimal string to a byte vector
    static std::vector<uint8_t> hexToBytes(const std::string& hex);
    // Converts bytes vector to hexadecimal string representation
    static std::string bytesToHex(const std::vector<uint8_t>& bytes);


};

// Utility functions
void appendUint32ToVector(std::vector<uint8_t>& buffer, uint32_t value);







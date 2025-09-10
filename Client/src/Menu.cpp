// Menu.cpp
#include "Menu.h"
#include "Protocol.h"
#include <iostream>
#include <vector>
#include <stdexcept>

// Constructor definition
Menu::Menu(ClientManager& clientMgr, CryptoManager& cryptoMgr, NetworkClient& netClient)
    : clientManager(clientMgr), cryptoManager(cryptoMgr), networkClient(netClient)
{

}


// Performs client registration by prompting for a username, generating the registration payload,
// sending the request to the server, processing the response, and saving the client info.
bool Menu::performRegistration() {
    if (clientManager.isRegistered()) {
        std::cerr << "Client already registered." << std::endl;
        return false;
    }

    std::string username;
    std::cout << "Enter username: ";
    std::getline(std::cin, username);

    try {
        // Debug: Print the entered username and its length.
        std::cout << "[DEBUG] Username entered: \"" << username << "\" (length: " << username.size() << ")" << std::endl;

        // Retrieve the RSA public key from CryptoManager.
        auto publicKey = cryptoManager.getPublicKey();
        std::cout << "[DEBUG] Retrieved public key. Size: " << publicKey.size() << " bytes." << std::endl;
        if (publicKey.size() != 160) {
            std::cerr << "[ERROR] Public key size is " << publicKey.size() << " (expected 160)." << std::endl;
            return false;
        }

        // Build the registration request payload using the Protocol class (request code 600).
        std::vector<uint8_t> payload = Protocol::buildRegistrationRequest(username, publicKey);
        std::cout << "[DEBUG] Registration payload built. Total size: " << payload.size() << " bytes." << std::endl;

        // Send the registration request to the server.
        std::vector<uint8_t> response = networkClient.sendRequest(600, payload);
        std::cout << "[DEBUG] Received response from server. Response size: " << response.size() << " bytes." << std::endl;

        // Check that the response has at least the header (7 bytes) + 16 bytes payload.
        if (response.size() < 23) {
            std::cerr << "[ERROR] Invalid response from server. Response size: " << response.size() << std::endl;
            return false;
        }

        // Extract response code (bytes 1-2 in the header, little-endian).
        uint16_t responseCode = static_cast<uint16_t>(response[1]) | (static_cast<uint16_t>(response[2]) << 8);
        std::cout << "[DEBUG] Response code: " << responseCode << std::endl;
        if (responseCode != 2100) {
            std::cerr << "[ERROR] Server responded with error code: " << responseCode << std::endl;
            return false;
        }

        // Extract the 16-byte client UUID from the response payload (bytes 7 to 22).
        std::vector<uint8_t> clientIdBytes(response.begin() + 7, response.begin() + 23);
        std::string uuidHex = Protocol::bytesToHex(clientIdBytes);
        std::cout << "[DEBUG] Extracted client UUID: " << uuidHex << std::endl;

        // Retrieve the private RSA key (Base64 encoded) from CryptoManager.
        std::string privateKeyBase64 = cryptoManager.getPrivateKeyBase64();
        std::cout << "[DEBUG] Retrieved private key (Base64 encoded)." << std::endl;

        // Save the client info using ClientManager.
        clientManager.saveClientInfo(username, uuidHex, privateKeyBase64);
        std::cout << "Client registered successfully!" << std::endl;
        std::cout << "UUID: " << uuidHex << std::endl;
        std::cout << "Information saved to file." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "[EXCEPTION] Exception during registration: " << e.what() << std::endl;
        return false;
    }

    return true;
}
bool Menu::performClientsListRequest() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    try {
        // Build an empty payload for the clients list request (request code 601).
        std::vector<uint8_t> payload = Protocol::buildClientsListRequest();
        std::cout << "[DEBUG] Sending clients list request (code 601)..." << std::endl;

        // Send the request and receive the response.
        std::vector<uint8_t> response = networkClient.sendRequest(601, payload);
        std::cout << "[DEBUG] Received response. Size: " << response.size() << " bytes." << std::endl;

        // We need at least a 7-byte header.
        if (response.size() < 7) {
            std::cerr << "[ERROR] Invalid response header size." << std::endl;
            return false;
        }

        // Extract response code from bytes [1..2] in little-endian.
        uint16_t responseCode = static_cast<uint16_t>(response[1]) |
            (static_cast<uint16_t>(response[2]) << 8);
        std::cout << "[DEBUG] Response code: " << responseCode << std::endl;
        if (responseCode != 2101) {
            std::cerr << "[ERROR] Unexpected response code: " << responseCode << std::endl;
            return false;
        }

        // The rest of the data is the payload.
        std::vector<uint8_t> payloadData(response.begin() + 7, response.end());

        // Each record is 16 bytes for the client ID + 255 bytes for the name = 271 bytes total.
        const size_t recordSize = 16 + 255;
        if (payloadData.size() % recordSize != 0) {
            std::cerr << "[ERROR] Payload size (" << payloadData.size()
                << ") is not a multiple of record size (" << recordSize << ")." << std::endl;
            return false;
        }

        size_t numRecords = payloadData.size() / recordSize;
        std::cout << "Clients List (" << numRecords << " clients):" << std::endl;

        // Clear or reuse userMap before re-populating
        userMap.clear();

        // Parse each record
        for (size_t i = 0; i < numRecords; ++i) {
            size_t offset = i * recordSize;

            // Extract the 16-byte client ID
            std::vector<uint8_t> clientIdBytes(
                payloadData.begin() + offset,
                payloadData.begin() + offset + 16
            );
            std::string clientIdHex = Protocol::bytesToHex(clientIdBytes);

            // Extract the 255-byte name field
            std::vector<uint8_t> nameBytes(
                payloadData.begin() + offset + 16,
                payloadData.begin() + offset + 16 + 255
            );

            // Convert nameBytes to a C-style string (null-terminated within 255 bytes)
            // This will stop at the first '\0' if present, or read the entire block otherwise.
            std::string clientName(reinterpret_cast<const char*>(nameBytes.data()));

            // Store the ID->Name mapping for future lookups (e.g., in performRetrieveMessages)
            userMap[clientIdHex] = clientName;

            // Print to console
            std::cout << "Client ID: " << clientIdHex << ", Name: " << clientName << std::endl;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "[EXCEPTION] Exception in performClientsListRequest: " << e.what() << std::endl;
        return false;
    }

    return true;
}

// Performs a public key request.
// Prompts the user for the target client's UUID (hexadecimal),
// sends a request (code 602), and displays the returned public key.
bool Menu::performPublicKeyRequest() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    // Prompt for the target username instead of the UUID.
    std::string targetUsername;
    std::cout << "Enter target username for public key request: ";
    std::getline(std::cin, targetUsername);

    // Lookup the target client's ID from the local userMap.
    std::string targetClientIdHex;
    bool found = false;
    for (const auto& entry : userMap) {
        if (entry.second == targetUsername) {
            targetClientIdHex = entry.first;
            found = true;
            break;
        }
    }
    if (!found) {
        std::cerr << "Target username not found in local client list. Please request the clients list first." << std::endl;
        return false;
    }

    // Convert the hexadecimal client ID to a 16-byte vector.
    std::vector<uint8_t> targetUUID = Protocol::hexToBytes(targetClientIdHex);
    if (targetUUID.size() != 16) {
        std::cerr << "Invalid target client ID length." << std::endl;
        return false;
    }

    // Build the payload for the public key request.
    std::vector<uint8_t> payload = Protocol::buildPublicKeyRequest(targetUUID);
    std::cout << "[DEBUG] Sending public key request..." << std::endl;

    try {
        // Send the request with code 130.
        std::vector<uint8_t> response = networkClient.sendRequest(602, payload);
        std::cout << "[DEBUG] Received response from server. Response size: " << response.size() << " bytes." << std::endl;

        // Ensure the response contains at least a 7-byte header plus 160 bytes of public key.
        if (response.size() < 7 + 160) {
            std::cerr << "[ERROR] Invalid response from server. Not enough data for public key." << std::endl;
            return false;
        }

        // Extract the response code from header bytes 1-2 (little-endian).
        uint16_t responseCode = static_cast<uint16_t>(response[1]) |
            (static_cast<uint16_t>(response[2]) << 8);
        std::cout << "[DEBUG] Response code: " << responseCode << std::endl;
        if (responseCode != 2102) {
            std::cerr << "[ERROR] Unexpected response code: " << responseCode << std::endl;
            return false;
        }

        // Extract the public key from the payload (bytes 7 to 7+160).
        std::vector<uint8_t> publicKey(response.begin() + 7, response.begin() + 7 + 160);
        std::string publicKeyHex = Protocol::bytesToHex(publicKey);
        std::cout << "Public key for target client: " << publicKeyHex << std::endl;

        // Store the retrieved public key in publicKeyMap for later use.
        publicKeyMap[targetClientIdHex] = publicKey;
    }
    catch (const std::exception& e) {
        std::cerr << "[EXCEPTION] Exception in performPublicKeyRequest: " << e.what() << std::endl;
        return false;
    }

    return true;
}

bool Menu::performRetrieveMessages() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    try {
        // 1) Build empty payload and send request code 604
        std::vector<uint8_t> payload = Protocol::buildRetrieveMessagesRequest();
        std::cout << "[DEBUG] Sending retrieve messages request..." << std::endl;

        std::vector<uint8_t> response = networkClient.sendRequest(604, payload);
        std::cout << "[DEBUG] Received response. Size: " << response.size() << " bytes." << std::endl;

        if (response.size() < 7) {
            std::cerr << "[ERROR] Invalid response header size." << std::endl;
            return false;
        }

        // 2) Check response code
        uint16_t responseCode = static_cast<uint16_t>(response[1]) | (static_cast<uint16_t>(response[2]) << 8);
        if (responseCode != 2104) {
            std::cerr << "[ERROR] Unexpected response code: " << responseCode << std::endl;
            return false;
        }

        // 3) Extract payload data (everything after the 7-byte header)
        std::vector<uint8_t> payloadData(response.begin() + 7, response.end());
        size_t offset = 0;

        while (offset < payloadData.size()) {
            // Check for minimum of 16 + 4 + 1 + 4 = 25 bytes
            if (offset + 25 > payloadData.size()) {
                std::cerr << "[ERROR] Incomplete message record in payload." << std::endl;
                break;
            }

            // 3a) FromClient (16 bytes)
            std::vector<uint8_t> fromClientBytes(payloadData.begin() + offset, payloadData.begin() + offset + 16);
            std::string fromClientHex = Protocol::bytesToHex(fromClientBytes);
            offset += 16;

            // 3b) Message ID (4 bytes, little-endian)
            uint32_t messageId =
                (static_cast<uint32_t>(payloadData[offset])) |
                (static_cast<uint32_t>(payloadData[offset + 1]) << 8) |
                (static_cast<uint32_t>(payloadData[offset + 2]) << 16) |
                (static_cast<uint32_t>(payloadData[offset + 3]) << 24);
            offset += 4;

            // 3c) Message Type (1 byte)
            uint8_t messageType = payloadData[offset];
            offset += 1;

            // 3d) Content Size (4 bytes, little-endian)
            uint32_t contentSize =
                (static_cast<uint32_t>(payloadData[offset])) |
                (static_cast<uint32_t>(payloadData[offset + 1]) << 8) |
                (static_cast<uint32_t>(payloadData[offset + 2]) << 16) |
                (static_cast<uint32_t>(payloadData[offset + 3]) << 24);
            offset += 4;

            if (offset + contentSize > payloadData.size()) {
                std::cerr << "[ERROR] Incomplete message content." << std::endl;
                break;
            }

            // 3e) Extract content
            std::vector<uint8_t> contentBytes(payloadData.begin() + offset, payloadData.begin() + offset + contentSize);
            offset += contentSize;

            // 4) Determine how to display the content based on the message type
            std::string displayContent;
            switch (messageType) {
            case 1: {
                // Request for symmetric key
                displayContent = "Request for symmetric key";
                break;
            }
            case 2: {
                // Symmetric key received (encrypted with our public key).
                // Decrypt with our private key to obtain the AES key, then store it.
                try {
                    std::vector<uint8_t> decryptedAESKey = cryptoManager.decryptRSA(contentBytes);
                    // Store it so we can later use it to decrypt text messages from this user
                    cryptoManager.saveAESKeyForUser(fromClientHex, decryptedAESKey);
                    displayContent = "symmetric key received";
                }
                catch (const std::exception& e) {
                    std::cerr << "[ERROR] Failed to decrypt AES key: " << e.what() << std::endl;
                    displayContent = "symmetric key (decryption failed)";
                }
                break;
            }
            case 3: {
                // Text message (encrypted with AES).
                // Attempt to retrieve the AES key for this user and decrypt.
                try {
                    std::vector<uint8_t> aesKey = cryptoManager.getAESKeyForUser(fromClientHex);
                    std::vector<uint8_t> decryptedText = cryptoManager.decryptAES(aesKey, contentBytes);
                    // Convert decrypted bytes to string (assuming ASCII)
                    displayContent = std::string(
                        reinterpret_cast<const char*>(decryptedText.data()),
                        decryptedText.size()
                    );
                }
                catch (const std::exception& e) {
                    // If no key is found or decryption fails
                    displayContent = "can't decrypt message";
                }
                break;
            }
            case 4: {
                // (Bonus) File message or other types, if needed
                // For now, let's just note it:
                displayContent = "(File message received - bonus not implemented)";
                break;
            }
            default: {
                // Unknown type
                displayContent = "(Unknown message type)";
                break;
            }
            }

            // 5) Print the message in the required format:
            //    From: <user name>
            //    Content:
            //    <content>
            //    -----<EOM>-----
            std::string fromName = getUserNameById(fromClientHex);
            std::cout << "From: " << fromName << std::endl;
            std::cout << "Content:" << std::endl;
            std::cout << displayContent << std::endl;
            std::cout << "-----<EOM>-----" << std::endl;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "[EXCEPTION] Exception in performRetrieveMessages: " << e.what() << std::endl;
        return false;
    }

    return true;
}
// Sends an encrypted text message to a target client (option 150).
bool Menu::performSendTextMessage() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    // Prompt for target username.
    std::string targetUsername;
    std::cout << "Enter target username: ";
    std::getline(std::cin, targetUsername);

    // Find the target client's ID by searching userMap.
    std::string targetClientIdHex;
    bool found = false;
    for (const auto& entry : userMap) {
        if (entry.second == targetUsername) {
            targetClientIdHex = entry.first;
            found = true;
            break;
        }
    }
    if (!found) {
        std::cerr << "Target username not found in local client list. Please request the clients list first." << std::endl;
        return false;
    }

    // Convert the hex string to a 16-byte vector.
    std::vector<uint8_t> targetClientId = Protocol::hexToBytes(targetClientIdHex);
    if (targetClientId.size() != 16) {
        std::cerr << "Invalid target client ID length." << std::endl;
        return false;
    }

    // Prompt for the text message content.
    std::string messageText;
    std::cout << "Enter message text: ";
    std::getline(std::cin, messageText);

    // Retrieve the symmetric AES key for the target client.
    std::vector<uint8_t> symKey;
    try {
        symKey = cryptoManager.getAESKeyForUser(targetClientIdHex);
    }
    catch (const std::exception& e) {
        std::cerr << "Symmetric key for target not found. Please request the symmetric key first." << std::endl;
        return false;
    }

    // Encrypt the text message using AES-128 in CBC mode.
    std::vector<uint8_t> plaintext(messageText.begin(), messageText.end());
    std::vector<uint8_t> encryptedMessage = cryptoManager.encryptAES(symKey, plaintext);

    // Build the payload for sending a text message.
    // Payload format: [16 bytes target client ID] + [1 byte message type (3)] + [4 bytes content size] + [encrypted message content]
    std::vector<uint8_t> payload = Protocol::buildSendMessageRequest(targetClientId, 3, encryptedMessage);

    try {
        // Send the request with code 603.
        std::vector<uint8_t> response = networkClient.sendRequest(603, payload);

        // Expect at least a 7-byte header.
        if (response.size() < 7) {
            std::cerr << "Invalid response from server." << std::endl;
            return false;
        }

        // Extract response code from header bytes [1-2] (little-endian).
        uint16_t responseCode = static_cast<uint16_t>(response[1]) |
            (static_cast<uint16_t>(response[2]) << 8);
        if (responseCode != 2103) {
            std::cerr << "Server did not acknowledge the message (response code: " << responseCode << ")." << std::endl;
            return false;
        }

        std::cout << "Message sent successfully!" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error sending message: " << e.what() << std::endl;
        return false;
    }

    return true;
}
// Sends a symmetric key request (option 151).
// This function prompts the user for the target username, looks up the corresponding client ID,
// builds the symmetric key request payload using the target's UUID, and sends the request to the server.
// The server is expected to acknowledge the request (e.g., with response code 2103).
bool Menu::performSymmetricKeyRequest() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    // Prompt for the target username.
    std::string targetUsername;
    std::cout << "Enter target username for symmetric key request: ";
    std::getline(std::cin, targetUsername);

    // Look up the target client's ID from the local userMap.
    std::string targetClientIdHex;
    bool found = false;
    for (const auto& entry : userMap) {
        if (entry.second == targetUsername) {
            targetClientIdHex = entry.first;
            found = true;
            break;
        }
    }
    if (!found) {
        std::cerr << "Target username not found in local client list. Please request the clients list first." << std::endl;
        return false;
    }

    // Convert the hexadecimal client ID to a 16-byte vector.
    std::vector<uint8_t> targetUUID = Protocol::hexToBytes(targetClientIdHex);
    if (targetUUID.size() != 16) {
        std::cerr << "Invalid target client ID length." << std::endl;
        return false;
    }

    // Build the payload for the symmetric key request.
    std::vector<uint8_t> payload = Protocol::buildSymmetricKeyRequest(targetUUID);

    try {
        // Send the request with code 151.
        std::vector<uint8_t> response = networkClient.sendRequest(151, payload);

        // Ensure the response has at least a 7-byte header.
        if (response.size() < 7) {
            std::cerr << "Invalid response from server." << std::endl;
            return false;
        }

        // Extract the response code from header bytes 1-2 (little-endian).
        uint16_t responseCode = static_cast<uint16_t>(response[1]) |
            (static_cast<uint16_t>(response[2]) << 8);
        if (responseCode != 2103) { // Assuming 2103 is the acknowledgment for symmetric key request
            std::cerr << "Server did not acknowledge symmetric key request (response code: " << responseCode << ")." << std::endl;
            return false;
        }

        std::cout << "Symmetric key request sent successfully." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error sending symmetric key request: " << e.what() << std::endl;
        return false;
    }

    return true;
}
bool Menu::performSendSymmetricKey() {
    if (!clientManager.isRegistered()) {
        std::cerr << "Client is not registered. Please register first." << std::endl;
        return false;
    }

    // Prompt for the target username.
    std::string targetUsername;
    std::cout << "Enter target username for sending symmetric key: ";
    std::getline(std::cin, targetUsername);

    // Look up the target client's ID from the local userMap.
    std::string targetClientIdHex;
    bool found = false;
    for (const auto& entry : userMap) {
        if (entry.second == targetUsername) {
            targetClientIdHex = entry.first;
            found = true;
            break;
        }
    }
    if (!found) {
        std::cerr << "Target username not found in local client list. Please request the clients list first." << std::endl;
        return false;
    }

    // Convert the target client's hex ID to a 16-byte vector.
    std::vector<uint8_t> targetUUID = Protocol::hexToBytes(targetClientIdHex);
    if (targetUUID.size() != 16) {
        std::cerr << "Invalid target client ID length." << std::endl;
        return false;
    }

    // Check if the target's public key is stored in publicKeyMap.
    if (publicKeyMap.find(targetClientIdHex) == publicKeyMap.end()) {
        std::cerr << "Target's public key not found. Please request the public key first." << std::endl;
        return false;
    }
    std::vector<uint8_t> targetPublicKey = publicKeyMap[targetClientIdHex];

    // Generate a new AES (symmetric) key.
    std::vector<uint8_t> aesKey = cryptoManager.generateAESKey();

    // Encrypt the AES key using RSA with the target's public key.
    std::vector<uint8_t> encryptedAESKey;
    try {
        encryptedAESKey = cryptoManager.encryptRSA(targetPublicKey, aesKey);
    }
    catch (const std::exception& e) {
        std::cerr << "Error encrypting AES key: " << e.what() << std::endl;
        return false;
    }

    // Store the generated AES key locally for the target client.
    cryptoManager.saveAESKeyForUser(targetClientIdHex, aesKey);

    // Build the payload for sending the symmetric key:
    // Format: [16 bytes target client ID] + [4 bytes encrypted AES key size] + [encrypted AES key bytes]
    std::vector<uint8_t> payload = Protocol::buildSendAESKeyRequest(targetUUID, encryptedAESKey);

    try {
        // Send the request with request code 152.
        std::vector<uint8_t> response = networkClient.sendRequest(152, payload);

        // Ensure the response includes at least a 7-byte header.
        if (response.size() < 7) {
            std::cerr << "Invalid response from server." << std::endl;
            return false;
        }

        // Extract the response code from header bytes 1-2 (little-endian).
        uint16_t responseCode = static_cast<uint16_t>(response[1]) |
            (static_cast<uint16_t>(response[2]) << 8);
        if (responseCode != 2103) {
            std::cerr << "Server did not acknowledge the symmetric key send (response code: " << responseCode << ")." << std::endl;
            return false;
        }

        std::cout << "Symmetric key sent successfully!" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error sending symmetric key: " << e.what() << std::endl;
        return false;
    }

    return true;
}



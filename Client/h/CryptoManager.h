#pragma once
#include <vector>
#include <string>
#include <unordered_map>
#include <stdexcept>
#include <cryptopp/osrng.h>
#include <cryptopp/rsa.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>
#include <cryptopp/queue.h>

class CryptoManager {
public:
    CryptoManager();

    // RSA Key Generation and Retrieval
    void generateRSAKeys();
    // Returns the public RSA key in DER format, padded/truncated to 160 bytes
    std::vector<uint8_t> getPublicKey() const;
    // Returns the private RSA key encoded in Base64
    std::string getPrivateKeyBase64() const;

    // AES Key Generation (static because it does not depend on the object state)
    static std::vector<uint8_t> generateAESKey();

    // AES Encryption/Decryption using AES-128 in CBC mode with a zero IV
    static std::vector<uint8_t> encryptAES(const std::vector<uint8_t>& key, const std::vector<uint8_t>& plaintext);
    static std::vector<uint8_t> decryptAES(const std::vector<uint8_t>& key, const std::vector<uint8_t>& ciphertext);

    // RSA Encryption/Decryption
    std::vector<uint8_t> encryptRSA(const std::vector<uint8_t>& publicKeyData, const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decryptRSA(const std::vector<uint8_t>& ciphertext);

    // AES Key Management for users (indexed by UUID)
    void storeAESKey(const std::string& userUUID, const std::vector<uint8_t>& aesKey);
    std::vector<uint8_t> getAESKeyForUser(const std::string& userUUID) const;
    void saveAESKeyForUser(const std::string& userUUID, const std::vector<uint8_t>& aesKey);

    // File Encryption using AES
    std::vector<uint8_t> encryptFileAES(const std::string& filePath, const std::vector<uint8_t>& aesKey);

private:
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSA::PrivateKey privateKey;
    CryptoPP::RSA::PublicKey publicKey;

    // Storage for AES keys for each user (indexed by UUID)
    std::unordered_map<std::string, std::vector<uint8_t>> userAESKeys;
};




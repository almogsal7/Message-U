// CryptoManager.cpp
// This file implements the CryptoManager class, which provides functionalities
// for RSA and AES encryption, decryption, key generation, key storage, and file encryption.

#include "CryptoManager.h"
#include <fstream>
#include <stdexcept>

// Constructor: Automatically generates an RSA key pair upon object initialization.
CryptoManager::CryptoManager() {
    generateRSAKeys();
}

// Generates an RSA key pair (1024 bits).
// The generated private key is stored in 'privateKey' and the corresponding public key in 'publicKey'.
void CryptoManager::generateRSAKeys() {
    privateKey.GenerateRandomWithKeySize(rng, 1024);
    publicKey.AssignFrom(privateKey);
}

// Returns the public RSA key in DER format, ensuring the resulting vector is exactly 160 bytes long.
// If the encoded key is shorter than 160 bytes, it is padded with zeros; if longer, it is truncated.
std::vector<uint8_t> CryptoManager::getPublicKey() const {
    CryptoPP::ByteQueue queue;
    publicKey.DEREncodePublicKey(queue);
    size_t keySize = queue.CurrentSize();
    std::vector<uint8_t> publicKeyVec(keySize);
    queue.Get(publicKeyVec.data(), keySize);

    // Ensure the public key vector is exactly 160 bytes.
    if (publicKeyVec.size() < 160)
        publicKeyVec.resize(160, 0);
    else if (publicKeyVec.size() > 160)
        publicKeyVec.resize(160);

    return publicKeyVec;
}

// Returns the private RSA key encoded in Base64 format.
// This method uses a Base64Encoder with line breaks disabled.
std::string CryptoManager::getPrivateKeyBase64() const {
    std::string encodedKey;
    try {
        CryptoPP::ByteQueue queue;
        // Encode the private key in DER format into the queue.
        privateKey.DEREncodePrivateKey(queue);

        // Allocate a StringSink on the heap.
        // The Base64Encoder will take ownership of the pointer.
        CryptoPP::Base64Encoder encoder(new CryptoPP::StringSink(encodedKey), false); // 'false' disables line breaks.

        // Copy the DER-encoded private key into the encoder.
        queue.CopyTo(encoder);
        // Finalize the encoding process.
        encoder.MessageEnd();
    }
    catch (const CryptoPP::Exception& e) {
        throw std::runtime_error(std::string("Crypto++ error in getPrivateKeyBase64: ") + e.what());
    }
    return encodedKey;
}



// Encrypts the given plaintext using RSA encryption with a provided public key (in DER format).
// Returns the resulting ciphertext as a vector of bytes.
std::vector<uint8_t> CryptoManager::encryptRSA(const std::vector<uint8_t>& publicKeyData, const std::vector<uint8_t>& plaintext) {
    CryptoPP::ByteQueue queue;
    queue.Put(publicKeyData.data(), publicKeyData.size());

    CryptoPP::RSA::PublicKey rsaPublicKey;
    rsaPublicKey.BERDecodePublicKey(queue, false, queue.MaxRetrievable());

    std::vector<uint8_t> ciphertext;
    CryptoPP::RSAES_OAEP_SHA_Encryptor encryptor(rsaPublicKey);
    CryptoPP::VectorSource source(plaintext, true,
        new CryptoPP::PK_EncryptorFilter(rng, encryptor, new CryptoPP::VectorSink(ciphertext)));
    return ciphertext;
}

// Decrypts the provided ciphertext using RSA decryption with the stored private key.
// Returns the decrypted plaintext as a vector of bytes.
std::vector<uint8_t> CryptoManager::decryptRSA(const std::vector<uint8_t>& ciphertext) {
    std::vector<uint8_t> plaintext;
    CryptoPP::RSAES_OAEP_SHA_Decryptor decryptor(privateKey);
    CryptoPP::VectorSource source(ciphertext, true,
        new CryptoPP::PK_DecryptorFilter(rng, decryptor, new CryptoPP::VectorSink(plaintext)));
    return plaintext;
}

// Generates a random AES key (128 bits / 16 bytes) using a local AutoSeededRandomPool.
std::vector<uint8_t> CryptoManager::generateAESKey() {
    std::vector<uint8_t> key(16);
    CryptoPP::AutoSeededRandomPool localRng;
    localRng.GenerateBlock(key.data(), key.size());
    return key;
}

// Encrypts the provided plaintext using AES-128 in CBC mode with a zero initialization vector (IV).
// Note: Using a zero IV is insecure in practice but is used here as specified.
std::vector<uint8_t> CryptoManager::encryptAES(const std::vector<uint8_t>& key, const std::vector<uint8_t>& plaintext) {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> iv(16, 0); // Zero IV
    CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption encryptor(key.data(), key.size(), iv.data());
    CryptoPP::VectorSource source(plaintext, true,
        new CryptoPP::StreamTransformationFilter(encryptor, new CryptoPP::VectorSink(ciphertext)));
    return ciphertext;
}

// Decrypts the provided ciphertext using AES-128 in CBC mode with a zero initialization vector (IV).
// Returns the decrypted plaintext as a vector of bytes.
std::vector<uint8_t> CryptoManager::decryptAES(const std::vector<uint8_t>& key, const std::vector<uint8_t>& ciphertext) {
    std::vector<uint8_t> plaintext;
    std::vector<uint8_t> iv(16, 0); // Zero IV
    CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption decryptor(key.data(), key.size(), iv.data());
    CryptoPP::VectorSource source(ciphertext, true,
        new CryptoPP::StreamTransformationFilter(decryptor, new CryptoPP::VectorSink(plaintext)));
    return plaintext;
}

// Stores the provided AES key for a specific user, identified by their UUID.
// The key is stored in an internal map (userAESKeys) for later retrieval.
void CryptoManager::storeAESKey(const std::string& userUUID, const std::vector<uint8_t>& aesKey) {
    userAESKeys[userUUID] = aesKey;
}

// Retrieves the stored AES key for the specified user UUID.
// Throws a runtime_error if the key is not found.
std::vector<uint8_t> CryptoManager::getAESKeyForUser(const std::string& userUUID) const {
    auto it = userAESKeys.find(userUUID);
    if (it == userAESKeys.end())
        throw std::runtime_error("AES key for user not found.");
    return it->second;
}

// A convenience wrapper that calls storeAESKey to save the AES key for a user.
void CryptoManager::saveAESKeyForUser(const std::string& userUUID, const std::vector<uint8_t>& aesKey) {
    storeAESKey(userUUID, aesKey);
}

// Encrypts the contents of the file at the given file path using AES encryption with the provided key.
// The file is read in binary mode, and the entire content is encrypted.
// Returns the encrypted file content as a vector of bytes.
std::vector<uint8_t> CryptoManager::encryptFileAES(const std::string& filePath, const std::vector<uint8_t>& aesKey) {
    std::ifstream file(filePath, std::ios::binary);
    if (!file.is_open())
        throw std::runtime_error("Unable to open file for encryption: " + filePath);

    std::vector<uint8_t> fileContent((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    return encryptAES(aesKey, fileContent);
}




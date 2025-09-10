// NetworkClient.cpp
#include "NetworkClient.h"
#include "Protocol.h"
#include "ClientManager.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <cstdint>

/**
 * @brief Reads the server IP address and port from a file.
 *
 * The file should contain a single line in the following format:
 * "127.0.0.1:1234"
 *
 * @param filename The name of the file to read (e.g., "server.info").
 * @return true if the server info was successfully read; otherwise, false.
 */
bool NetworkClient::readServerInfo(const std::string& filename) {
    std::ifstream file(filename);
    if (!file.is_open()) {
        return false;
    }

    std::string line;
    if (!std::getline(file, line)) {
        return false;
    }

    std::istringstream iss(line);
    // Extract the server IP up to the ':' character.
    if (!std::getline(iss, serverIP, ':')) {
        return false;
    }

    std::string portStr;
    // Extract the port number as a string.
    if (!std::getline(iss, portStr)) {
        return false;
    }

    try {
        // Convert the port string to an unsigned short.
        serverPort = static_cast<unsigned short>(std::stoi(portStr));
    }
    catch (...) {
        return false;
    }

    return true;
}

/**
 * @brief Constructs a NetworkClient object.
 *
 * Reads the server information from the specified file and initializes the socket.
 *
 * @param serverInfoFile The filename containing the server IP and port.
 * @throws std::runtime_error if the server information cannot be read.
 */
NetworkClient::NetworkClient(const std::string& serverInfoFile)
    : socket(io_context)
{
    if (!readServerInfo(serverInfoFile)) {
        throw std::runtime_error("Failed to read server info from file: " + serverInfoFile);
    }
}

/**
 * @brief Establishes a TCP connection to the server.
 *
 * Uses Boost.Asio's resolver to translate the server IP and port into endpoints,
 * and then connects the socket.
 *
 * @return true if the connection is successful; otherwise, false.
 */
bool NetworkClient::connect() {
    try {
        boost::asio::ip::tcp::resolver resolver(io_context);
        boost::asio::connect(socket, resolver.resolve(serverIP, std::to_string(serverPort)));
        return true;
    }
    catch (const boost::system::system_error& e) {
        std::cerr << "Connection error: " << e.what() << std::endl;
        return false;
    }
}

/**
 * @brief Closes the TCP connection if it is open.
 *
 * Any error during disconnect is logged to the standard error stream.
 */
void NetworkClient::disconnect() {
    if (socket.is_open()) {
        boost::system::error_code ec;
        socket.close(ec);
        if (ec) {
            std::cerr << "Error during disconnect: " << ec.message() << std::endl;
        }
    }
}

/**
 * @brief Sends data over the established TCP connection.
 *
 * @param data The vector of bytes to send.
 * @return true if the data is successfully sent; otherwise, false.
 */
bool NetworkClient::sendData(const std::vector<uint8_t>& data) {
    try {
        boost::asio::write(socket, boost::asio::buffer(data));
        return true;
    }
    catch (const boost::system::system_error& e) {
        std::cerr << "Send error: " << e.what() << std::endl;
        return false;
    }
}

/**
 * @brief Receives a specified amount of data from the socket.
 *
 * Resizes the provided vector to the required length and fills it with the incoming bytes.
 *
 * @param data Reference to the vector where received data will be stored.
 * @param length The number of bytes to receive.
 * @return true if the exact number of bytes is received; otherwise, false.
 */
bool NetworkClient::receiveData(std::vector<uint8_t>& data, size_t length) {
    data.resize(length);
    try {
        size_t received = boost::asio::read(socket, boost::asio::buffer(data, length));
        return (received == length);
    }
    catch (const boost::system::system_error& e) {
        std::cerr << "Receive error: " << e.what() << std::endl;
        return false;
    }
}

/**
 * @brief Receives a fixed 7-byte response header from the server.
 *
 * @return A vector containing the 7-byte header.
 * @throws std::runtime_error if the header cannot be fully received.
 */
std::vector<uint8_t> NetworkClient::receiveResponseHeader() {
    std::vector<uint8_t> header;
    if (!receiveData(header, 7)) {
        throw std::runtime_error("Failed to receive response header (7 bytes).");
    }
    return header;
}

/**
 * @brief Receives the full response from the server.
 *
 * First, a 7-byte header is received, then the payload size is extracted from the header,
 * and the corresponding payload is received. The header and payload are concatenated.
 *
 * @return A vector containing the full response (header followed by payload).
 * @throws std::runtime_error if the payload cannot be fully received.
 */
std::vector<uint8_t> NetworkClient::receiveResponse() {
    // Receive the 7-byte header first.
    auto header = receiveResponseHeader();

    // Extract payload size (little-endian) from header bytes [3] to [6].
    uint32_t payloadSize = static_cast<uint32_t>(header[3]) |
        (static_cast<uint32_t>(header[4]) << 8) |
        (static_cast<uint32_t>(header[5]) << 16) |
        (static_cast<uint32_t>(header[6]) << 24);

    // Receive payload if payloadSize is greater than 0.
    std::vector<uint8_t> payload;
    if (payloadSize > 0) {
        if (!receiveData(payload, payloadSize)) {
            throw std::runtime_error("Failed to receive response payload.");
        }
    }

    // Concatenate header and payload.
    header.insert(header.end(), payload.begin(), payload.end());
    return header;
}

/**
 * @brief Sends a request to the server and receives its response.
 *
 * The request is built with a 23-byte header followed by the actual payload.
 * The header layout is as follows:
 * - Bytes 0..15: Client ID (currently unknown or set to zeros)
 * - Byte 16: Version (set to 2)
 * - Bytes 17..18: Request code in little-endian format
 * - Bytes 19..22: Payload size in little-endian format
 *
 * @param requestCode The request code indicating the type of request.
 * @param payload The payload data to be sent with the request.
 * @return A vector containing the full response from the server.
 * @throws std::runtime_error if the connection fails or data cannot be sent/received.
 */
 // In NetworkClient.cpp (example revision)
std::vector<uint8_t> NetworkClient::sendRequest(uint16_t requestCode, const std::vector<uint8_t>& payload) {
    if (!connect()) {
        throw std::runtime_error("Unable to connect to server.");
    }

    // Build a 23-byte header, initially filled with zeros.
    std::vector<uint8_t> request(23, 0);

    // [0..15] -> Client ID: fill this with the client's unique ID if available.
    if (!clientIdHex_.empty()) {
        // Use the static Protocol::hexToBytes function to convert the hex string to a 16-byte vector.
        std::vector<uint8_t> clientId = Protocol::hexToBytes(clientIdHex_);
        if (clientId.size() == 16) {
            std::copy(clientId.begin(), clientId.end(), request.begin());
        }
        else {
            std::cerr << "Warning: Client ID is not 16 bytes; leaving header zeros." << std::endl;
        }
    }
    else {
        std::cerr << "Warning: No client ID set in NetworkClient; leaving header zeros." << std::endl;
    }

    // [16] -> Version (set to 2)
    request[16] = 2;
    // [17..18] -> Request code in little-endian.
    request[17] = static_cast<uint8_t>(requestCode & 0xFF);
    request[18] = static_cast<uint8_t>((requestCode >> 8) & 0xFF);
    // [19..22] -> Payload size in little-endian.
    uint32_t payloadSize = static_cast<uint32_t>(payload.size());
    request[19] = static_cast<uint8_t>(payloadSize & 0xFF);
    request[20] = static_cast<uint8_t>((payloadSize >> 8) & 0xFF);
    request[21] = static_cast<uint8_t>((payloadSize >> 16) & 0xFF);
    request[22] = static_cast<uint8_t>((payloadSize >> 24) & 0xFF);

    // Append the actual payload to the header.
    request.insert(request.end(), payload.begin(), payload.end());

    // Send the complete request.
    if (!sendData(request)) {
        disconnect();
        throw std::runtime_error("Failed to send request data to server.");
    }

    std::vector<uint8_t> response;
    try {
        response = receiveResponse();
    }
    catch (const std::runtime_error& e) {
        disconnect();
        throw; // Rethrow the exception.
    }

    disconnect();
    return response;
}






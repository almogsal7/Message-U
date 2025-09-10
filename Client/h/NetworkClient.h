#pragma once
#include <boost/asio.hpp>
#include <string>
#include <vector>

/**
 * @brief The NetworkClient class manages TCP communication with the server.
 *
 * This class reads the server IP and port from a file, connects to the server,
 * sends requests (composed of a header and payload), receives responses,
 * and then disconnects.
 */
class NetworkClient {
private:
    std::string clientIdHex_; // should hold the registered client's ID (hex string)
    // ...
public:
    void setClientID(const std::string& id) { clientIdHex_ = id; }
    /**
     * @brief Constructs a NetworkClient by reading server info (IP:Port) from the specified file.
     * @param serverInfoFile Name of the file containing the server IP and port.
     * @throws std::runtime_error if server info cannot be read properly.
     */
    NetworkClient(const std::string& serverInfoFile);

    /**
     * @brief Establishes a TCP connection with the server.
     * @return True if connection is successful, false otherwise.
     */
    bool connect();

    /**
     * @brief Disconnects from the server if connected.
     */
    void disconnect();

    /**
     * @brief Sends data over the established TCP connection.
     * @param data A vector of bytes to send.
     * @return True if data was sent successfully, false otherwise.
     */
    bool sendData(const std::vector<uint8_t>& data);

    /**
     * @brief Receives an exact number of bytes from the TCP socket.
     * @param data Vector to store the received bytes.
     * @param length Number of bytes to receive.
     * @return True if exactly length bytes are received, false otherwise.
     */
    bool receiveData(std::vector<uint8_t>& data, size_t length);

    /**
     * @brief Receives the response header (7 bytes: [Version (1) + Code (2) + Payload Size (4)]).
     * @return A vector containing the header bytes.
     * @throws std::runtime_error if unable to receive the header properly.
     */
    std::vector<uint8_t> receiveResponseHeader();

    /**
     * @brief Receives a complete response from the server (header + payload).
     * @return A vector of bytes representing the entire response.
     * @throws std::runtime_error if any part of the response cannot be received.
     */
    std::vector<uint8_t> receiveResponse();

    /**
     * @brief Builds and sends a request (header + payload) to the server, then receives a response.
     *
     * The request header format (23 bytes total):
     * - 16 bytes: Client ID (zeros if not yet registered)
     * - 1 byte:  Version (e.g., 2)
     * - 2 bytes: Request Code (little-endian)
     * - 4 bytes: Payload Size (little-endian)
     * Followed by the actual payload.
     *
     * @param requestCode The numeric request code (e.g., 600 for registration).
     * @param payload The request payload.
     * @return The server's full response (header + payload).
     * @throws std::runtime_error if connection, sending, or receiving fails.
     */
    std::vector<uint8_t> sendRequest(uint16_t requestCode, const std::vector<uint8_t>& payload);

private:
    /**
     * @brief Reads the server IP and port from the given file (e.g., "server.info").
     * The file should contain a single line in the format "IP:PORT".
     * @param filename The file name to read from.
     * @return True if the file is read successfully and the IP/port are valid.
     */
    bool readServerInfo(const std::string& filename);

    std::string serverIP;
    unsigned short serverPort;

    boost::asio::io_context io_context;
    boost::asio::ip::tcp::socket socket;
};




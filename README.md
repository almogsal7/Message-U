MessageU: Secure End-to-End Encrypted Messenger
MessageU is a secure, console-based instant messaging application built on a client-server architecture with a strong focus on security and end-to-end encryption (E2EE). This project demonstrates advanced concepts in network programming, cryptography, and multi-language software development.

The system is composed of two main components:
A Python-based server responsible for user registration, message routing, and managing user presence. The server is designed to be stateless and handles multiple concurrent clients.

A C++ client application that provides the user interface and handles all cryptographic operations. This ensures that messages are encrypted on the sender's device and can only be decrypted by the intended recipient, making the communication private and secure even from the server itself.
Key Features:
End-to-End Encryption (E2EE): Utilizes a hybrid encryption model. RSA (1024-bit) is used for a secure, asynchronous key exchange, while AES-CBC (128-bit) is used for fast, symmetric encryption of the messages themselves.
Custom Binary Protocol: All communication between the client and server is handled over TCP using a well-defined custom binary protocol, ensuring efficient and reliable data transfer.
Client-Server Architecture: A robust architecture that supports both online and offline messaging. The server queues messages for offline users, who receive them upon their next connection.
User Management: The server manages user registration, maintains a list of all registered clients, and handles requests for public keys to initiate secure conversations.
Cross-Language Development: Integrates a Python backend with a C++ frontend, showcasing interoperability between different technology stacks.

Server:
Language: Python 3
Libraries: socket, threading/selectors, struct
Database (Bonus): SQL (e.g., SQLite)
Client:
Language: C++11 (or later)
Cryptography: Crypto++ library
Networking: Boost.Asio
Protocol: Custom Binary Protocol over TCP/IP

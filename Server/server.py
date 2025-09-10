import socket
import struct
import sqlite3
import uuid
import threading

# ----------------- Utility Functions -----------------

def read_port_from_file(filename="myport.info", default_port=1357):
    """
    Reads the port number from 'myport.info'. If the file doesn't exist or its content is invalid,
    returns the default port.
    """
    try:
        with open(filename, 'r', encoding='utf-8') as file:
            port_str = file.readline().strip()
            return int(port_str.strip())
    except (FileNotFoundError, ValueError) as e:
        print(f"Warning: {e}. Using default port {default_port}.")
        return default_port

def recv_all(sock, length):
    """
    Receives exactly 'length' bytes from the socket.
    """
    data = b''
    while len(data) < length:
        more = sock.recv(length - len(data))
        if not more:
            raise ConnectionError("Socket connection closed prematurely")
        data += more
    return data

# ----------------- Database and Registration -----------------

def init_database(db_filename="defensive.db"):
    """
    Initializes the SQLite database and creates the required tables if they do not exist.
    Tables: clients and messages.
    """
    conn = sqlite3.connect(db_filename)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS clients (
            ID TEXT PRIMARY KEY,
            UserName TEXT NOT NULL,
            PublicKey BLOB NOT NULL,
            LastSeen DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            ToClient TEXT NOT NULL,
            FromClient TEXT NOT NULL,
            Type INTEGER NOT NULL,
            Content BLOB,
            FOREIGN KEY (ToClient) REFERENCES clients(ID),
            FOREIGN KEY (FromClient) REFERENCES clients(ID)
        )
    """)
    conn.commit()
    conn.close()
    print(f"Database initialized: {db_filename}")

def client_register(payload):
    """
    Handles client registration request (Request Code 600).
    Expects payload of 415 bytes (255 bytes username + 160 bytes public key).
    Generates a new client UUID, inserts the client into the database,
    and returns the client ID as 16 bytes.
    """
    format_client = "<255s160s"
    name_bytes, public_key = struct.unpack(format_client, payload)
    username = name_bytes.split(b'\x00', 1)[0].decode('ascii')

    # Generate new UUID (as hex string)
    client_id = uuid.uuid4().hex

    conn = sqlite3.connect("defensive.db")
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO clients (ID, UserName, PublicKey) VALUES (?, ?, ?)",
                       (client_id, username, public_key))
        conn.commit()
        print(f"Client '{username}' with ID {client_id} saved to database.")
    except sqlite3.IntegrityError:
        print(f"Username '{username}' already exists.")
    finally:
        conn.close()
    # Return client_id as bytes (16 bytes from hex)
    return bytes.fromhex(client_id)

def send_registration_response(client_socket, client_id):
    """
    Sends registration response (Response Code 2100) with server version 2.
    Payload is the new client ID (16 bytes).
    """
    version = 2
    response_code = 2100  # Registration success code
    payload_size = len(client_id)  # should be 16 bytes
    response_format = "<BHI16s"  # Version, response code, payload size, client ID
    response_message = struct.pack(response_format, version, response_code, payload_size, client_id)
    client_socket.sendall(response_message)
    print("Sent registration response to client.")

# ----------------- Clients List and Public Key -----------------

def send_clients_list_response(client_socket, requesting_client_id):
    """
    Sends clients list response (Response Code 2101) with server version 2.
    The payload is a concatenation of records for each client (16 bytes client ID + 255 bytes username),
    excluding the requesting client.
    """
    version = 2
    response_code = 2101
    conn = sqlite3.connect("defensive.db")
    cursor = conn.cursor()
    cursor.execute("SELECT ID, UserName FROM clients WHERE ID != ?", (requesting_client_id.hex(),))
    clients_data = cursor.fetchall()
    conn.close()

    payload = b""
    for db_client_id, username in clients_data:
        client_id_bytes = bytes.fromhex(db_client_id)  # 16 bytes
        username_bytes = username.encode('ascii')
        username_padded = username_bytes.ljust(255, b'\x00')
        payload += client_id_bytes + username_padded

    payload_size = len(payload)
    header_format = "<BHI"
    header = struct.pack(header_format, version, response_code, payload_size)
    client_socket.sendall(header + payload)
    print("Sent clients list response to client.")

def handle_public_key_request(payload, client_socket):
    """
    Handles public key request (Request Code 602).
    Expects payload of exactly 16 bytes (target client's ID).
    Retrieves the target client's public key from the database and sends it back with response code 2102.
    """
    if len(payload) != 16:
        print("Invalid payload length for public key request.")
        send_error_response(client_socket, "Invalid payload for public key request")
        return

    target_client_id = payload.hex()
    conn = sqlite3.connect("defensive.db")
    cursor = conn.cursor()
    cursor.execute("SELECT PublicKey FROM clients WHERE ID = ?", (target_client_id,))
    row = cursor.fetchone()
    conn.close()

    if row is None:
        print("Target client not found in the database.")
        send_error_response(client_socket, "Public key not found")
        return

    public_key = row[0]  # Expected to be 160 bytes
    version = 2
    response_code = 2102
    payload_size = 160
    header_format = "<BHI"
    header = struct.pack(header_format, version, response_code, payload_size)
    client_socket.sendall(header + public_key)
    print("Sent public key response for target client ID:", target_client_id)

# ----------------- Symmetric Key Requests -----------------

def handle_sym_key_request(payload, client_socket, sender_client_id):
    """
    Handles symmetric key request (Request Code 151).
    Expects payload of 16 bytes representing the target client's ID.
    Inserts a message of type 1 (symmetric key request) into the database.
    """
    if len(payload) != 16:
        print("Invalid payload length for symmetric key request.")
        send_error_response(client_socket, "Invalid payload for symmetric key request")
        return

    target_client_id = payload.hex()
    conn = None
    try:
        conn = sqlite3.connect("defensive.db")
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (ToClient, FromClient, Type, Content) VALUES (?, ?, ?, ?)",
            (target_client_id, sender_client_id.hex(), 1, b"")
        )
        conn.commit()
        print("Stored symmetric key request message.")
    except sqlite3.Error as e:
        print("Error storing symmetric key request message:", e)
    finally:
        if conn is not None:
            conn.close()

    send_message_acknowledgment(client_socket)

def handle_send_sym_key(payload, client_socket, sender_client_id):
    """
    Handles sending symmetric key (Request Code 152).
    Expects payload structure:
      - Destination Client ID: 16 bytes
      - Symmetric Key Size: 4 bytes (unsigned int)
      - Symmetric Key: variable length as specified by the key size.
    Inserts a message of type 2 (sending symmetric key) into the database.
    """
    header_format = "<16sI"
    header_size = struct.calcsize(header_format)

    if len(payload) < header_size:
        print("Payload too short for symmetric key sending.")
        send_error_response(client_socket, "Payload too short for symmetric key sending")
        return

    dest_client_id_bytes, sym_key_size = struct.unpack(header_format, payload[:header_size])
    if len(payload[header_size:]) != sym_key_size:
        print("Symmetric key size mismatch.")
        send_error_response(client_socket, "Symmetric key size mismatch")
        return

    sym_key = payload[header_size:]
    conn = None
    try:
        conn = sqlite3.connect("defensive.db")
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (ToClient, FromClient, Type, Content) VALUES (?, ?, ?, ?)",
            (dest_client_id_bytes.hex(), sender_client_id.hex(), 2, sym_key)
        )
        conn.commit()
        print("Stored symmetric key message.")
    except sqlite3.Error as e:
        print("Error storing symmetric key message:", e)
    finally:
        if conn is not None:
            conn.close()

    send_message_acknowledgment(client_socket)

# ----------------- Message Sending and Retrieval -----------------

def handle_send_message(payload, sender_client_id, client_socket):
    """
    Handles send message request (Request Code 603).
    Expects payload structure:
      - Destination Client ID: 16 bytes
      - Message Type: 1 byte (e.g., 3 for text message)
      - Content Size: 4 bytes
      - Message Content: variable length (encrypted text)
    Inserts the message into the database.
    """
    header_format = "<16sBI"
    header_size = struct.calcsize(header_format)

    if len(payload) < header_size:
        print("Payload too short for send message header.")
        return

    dest_client_id_bytes, message_type, content_size = struct.unpack(header_format, payload[:header_size])
    if len(payload[header_size:]) != content_size:
        print("Payload content size mismatch.")
        return

    message_content = payload[header_size:]
    conn = None
    try:
        conn = sqlite3.connect("defensive.db")
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (ToClient, FromClient, Type, Content) VALUES (?, ?, ?, ?)",
            (dest_client_id_bytes.hex(), sender_client_id.hex(), message_type, message_content)
        )
        conn.commit()
        print(f"Stored message from {sender_client_id.hex()} to {dest_client_id_bytes.hex()} successfully.")
    except sqlite3.Error as e:
        print("Error storing message:", e)
    finally:
        if conn is not None:
            conn.close()

    send_message_acknowledgment(client_socket)

def handle_retrieve_messages(client_socket, requesting_client_id):
    """
    Handles retrieving waiting messages (Request Code 604) for the requesting client.
    Queries the database for messages where ToClient matches the client's ID.
    For each message, constructs a record with:
      - FromClient ID (16 bytes)
      - Message ID (4 bytes)
      - Message Type (1 byte)
      - Message Size (4 bytes)
      - Content (variable length)
    Deletes the retrieved messages from the database and sends a response with response code 2104.
    """
    conn = None
    try:
        conn = sqlite3.connect("defensive.db")
        cursor = conn.cursor()
        req_client_hex = requesting_client_id.hex()
        cursor.execute("SELECT ID, FromClient, Type, Content FROM messages WHERE ToClient = ?", (req_client_hex,))
        messages = cursor.fetchall()
        payload = b""
        for msg in messages:
            msg_id, from_client_hex, msg_type, content = msg
            from_client_bytes = bytes.fromhex(from_client_hex)
            msg_id_bytes = struct.pack("<I", msg_id)
            msg_type_bytes = struct.pack("<B", msg_type)
            content_size = len(content)
            content_size_bytes = struct.pack("<I", content_size)
            payload += from_client_bytes + msg_id_bytes + msg_type_bytes + content_size_bytes + content
        cursor.execute("DELETE FROM messages WHERE ToClient = ?", (req_client_hex,))
        conn.commit()
    except sqlite3.Error as e:
        print("Error retrieving messages:", e)
        payload = b""
    finally:
        if conn is not None:
            conn.close()

    version = 2
    response_code = 2104
    payload_size = len(payload)
    header_format = "<BHI"
    header = struct.pack(header_format, version, response_code, payload_size)
    client_socket.sendall(header + payload)
    print(f"Sent waiting messages response (code 2104) with payload size {payload_size} bytes.")

# ----------------- File Sending -----------------


    send_message_acknowledgment(client_socket)

# ----------------- Common Response Functions -----------------

def send_message_acknowledgment(client_socket):
    """
    Sends an acknowledgment response for a successfully stored message.
    Response structure:
      - Version: 2
      - Response Code: 2103 (message sent success)
      - Payload Size: 0
    """
    version = 2
    response_code = 2103
    payload_size = 0
    header_format = "<BHI"
    header = struct.pack(header_format, version, response_code, payload_size)
    client_socket.sendall(header)
    print("Sent message acknowledgment to sender.")

def send_error_response(client_socket, error_message):
    """
    Sends an error response with response code 9000 and no payload.
    """
    version = 2
    response_code = 9000
    payload_size = 0
    header_format = "<BHI"
    header = struct.pack(header_format, version, response_code, payload_size)
    client_socket.sendall(header)
    print("Sent error response:", error_message)

# ----------------- Client Request Handling -----------------

def handle_client(client_socket):
    """
    Handles incoming client requests by reading the header, determining the request code,
    and dispatching the payload to the appropriate handler function.
    """
    header_format = "<16sBHI"  # Client ID (16 bytes), Version (1 byte), Code (2 bytes), Payload Size (4 bytes)
    header_size = struct.calcsize(header_format)
    header_data = recv_all(client_socket, header_size)

    if len(header_data) < header_size:
        print("Incomplete header received.")
        return

    client_id_field, version, code, payload_size = struct.unpack(header_format, header_data)
    payload = recv_all(client_socket, payload_size) if payload_size > 0 else b''

    if code == 600:
        new_client_id = client_register(payload)
        send_registration_response(client_socket, new_client_id)
    elif code == 601:
        send_clients_list_response(client_socket, client_id_field)
    elif code == 602:
        handle_public_key_request(payload, client_socket)
    elif code == 603:
        handle_send_message(payload, client_id_field, client_socket)
    elif code == 604:
        handle_retrieve_messages(client_socket, client_id_field)
    elif code == 151:
        handle_sym_key_request(payload, client_socket, client_id_field)
    elif code == 152:
        handle_send_sym_key(payload, client_socket, client_id_field)
    else:
        print(f"Unhandled request code: {code}")

# ----------------- Server Main Loop -----------------

def start_server(p):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind(('0.0.0.0', p))
        server_socket.listen()
        print(f"Server listening on port {p}...")
        while True:
            client_socket, addr = server_socket.accept()
            print(f"Client connected from {addr}")
            # Spawn a new thread for each client connection
            client_thread = threading.Thread(target=handle_client, args=(client_socket,))
            client_thread.daemon = True  # Optional: set as daemon so threads exit with the main program
            client_thread.start()

# ----------------- Main Entry Point -----------------

if __name__ == "__main__":
    port = read_port_from_file()
    init_database()  # Initialize the database
    start_server(port)
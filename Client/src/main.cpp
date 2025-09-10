// main.cpp
#include "Menu.h"
#include "ClientManager.h"
#include "CryptoManager.h"
#include "NetworkClient.h"
#include <iostream>

int main() {
    try {
        // Initialize the client components.
        ClientManager clientManager;
        CryptoManager cryptoManager;
        NetworkClient networkClient("server.info");

        // Create the Menu instance which manages all client actions.
        Menu menu(clientManager, cryptoManager, networkClient);

        int choice = 0;
        while (true) {
            // Display the menu.
            std::cout << "\nMenu:" << std::endl;
            std::cout << "110) Register" << std::endl;
            std::cout << "120) Request Clients List" << std::endl;
            std::cout << "130) Request Public Key" << std::endl;
            std::cout << "140) Retrieve Waiting Messages" << std::endl;
            std::cout << "150) Send Text Message" << std::endl;
            std::cout << "151) Request Symmetric Key" << std::endl;
            std::cout << "152) Send Symmetric Key" << std::endl;
            std::cout << "0) Exit" << std::endl;
            std::cout << "Enter choice: ";
            std::cin >> choice;
            std::cin.ignore();  // Clear newline from input buffer

            switch (choice) {
            case 110:
                if (menu.performRegistration()) {
                 // Update the network client with the registered client's ID.
                    networkClient.setClientID(clientManager.getUUID());
                }
                break;
            case 120:
                menu.performClientsListRequest();
                break;
            case 130:
                menu.performPublicKeyRequest();
                break;
            case 140:
                menu.performRetrieveMessages();
                break;
            case 150:
                menu.performSendTextMessage();
                break;
            case 151:
                menu.performSymmetricKeyRequest();
                break;
            case 152:
                menu.performSendSymmetricKey();
                break;
            case 0:
                std::cout << "Exiting client." << std::endl;
                return 0;
            default:
                std::cout << "Invalid option. Please try again." << std::endl;
            }
        }
    }
    catch (const std::exception& ex) {
        std::cerr << "Exception caught in main: " << ex.what() << std::endl;
        return -1;
    }

    return 0;
}





















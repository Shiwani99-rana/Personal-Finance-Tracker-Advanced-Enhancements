#include <iostream>
#include <fstream>
#include <string>
#include <unordered_map>
#include <queue>
#include <regex>
#include <sstream>
#include <limits>
#include <stdexcept>
#include <functional>

const std::string TRANSACTION_FILE   = "transactions.enc";   //encrypted storage
const std::string CSV_EXPORT_FILE    = "transactions.csv";   //human-readable export
const std::string USER_FILE          = "users.txt";
const char        XOR_KEY            = 0x5A;  //simple XOR key for encryption
const int         MAX_RECENT         = 10;    //how many recent transactions to track

std::string trim(const std::string &s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}


std::string hashPassword(const std::string &password) {
    std::hash<std::string> hasher;
    size_t hashed = hasher(password);
    return std::to_string(hashed);
}

std::string xorString(const std::string &input, char key) {
    std::string result = input;
    for (char &c : result) {
        c = c ^ key;
    }
    return result;
}

std::string toHex(const std::string &input) {
    static const char *hexDigits = "0123456789ABCDEF";
    std::string output;
    output.reserve(input.size() * 2);
    for (unsigned char c : input) {
        output.push_back(hexDigits[c >> 4]);
        output.push_back(hexDigits[c & 0x0F]);
    }
    return output;
}

std::string fromHex(const std::string &hex) {
    std::string output;
    if (hex.size() % 2 != 0) return output;
    output.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned char high = static_cast<unsigned char>(std::stoi(hex.substr(i, 1), nullptr, 16));
        unsigned char low  = static_cast<unsigned char>(std::stoi(hex.substr(i + 1, 1), nullptr, 16));
        unsigned char value = static_cast<unsigned char>((high << 4) | low);
        output.push_back(static_cast<char>(value));
    }
    return output;
}

//safe integer input with validation
int readIntInRange(const std::string &prompt, int minVal, int maxVal) {
    while (true) {
        std::cout << prompt;
        std::string line;
        std::getline(std::cin, line);
        line = trim(line);
        try {
            int value = std::stoi(line);
            if (value < minVal || value > maxVal) {
                std::cout << "Please enter a number between " << minVal << " and " << maxVal << ".\n";
                continue;
            }
            return value;
        } catch (std::exception &) {
            std::cout << "Invalid number. Please try again.\n";
        }
    }
}

//safe double input with validation
double readDouble(const std::string &prompt) {
    while (true) {
        std::cout << prompt;
        std::string line;
        std::getline(std::cin, line);
        line = trim(line);
        try {
            double value = std::stod(line);
            return value;
        } catch (std::exception &) {
            std::cout << "Invalid amount. Please enter a valid number.\n";
        }
    }
}

//non-empty string input
std::string readNonEmptyLine(const std::string &prompt) {
    while (true) {
        std::cout << prompt;
        std::string line;
        std::getline(std::cin, line);
        line = trim(line);
        if (!line.empty()) return line;
        std::cout << "Input cannot be empty. Please try again.\n";
    }
}

// Date validation: format YYYY-MM-DD
bool isValidDate(const std::string &date) {
    std::regex pattern("^\\d{4}-\\d{2}-\\d{2}$");
    return std::regex_match(date, pattern);
}

//auth part

enum class Role {
    USER,
    ADMIN
};

struct User {
    std::string username;
    std::string passwordHash;
    Role role;
};

class AuthManager {
private:
    std::unordered_map<std::string, User> users;

    Role roleFromString(const std::string &r) {
        if (r == "ADMIN") return Role::ADMIN;
        return Role::USER;
    }

    std::string roleToString(Role r) {
        return (r == Role::ADMIN) ? "ADMIN" : "USER";
    }

public:
    AuthManager() {
        loadUsers();
        if (users.empty()) {
            //create default admin if no users exist
            User admin;
            admin.username = "admin";
            admin.passwordHash = hashPassword("admin123");
            admin.role = Role::ADMIN;
            users[admin.username] = admin;
            saveUsers();
            std::cout << "No users found. Default admin created: username='admin', password='admin123'\n";
        }
    }

    void loadUsers() {
        users.clear();
        std::ifstream in(USER_FILE);
        if (!in.is_open()) {
            return;
        }
        std::string line;
        while (std::getline(in, line)) {
            line = trim(line);
            if (line.empty()) continue;
            std::stringstream ss(line);
            std::string username, hash, roleStr;
            std::getline(ss, username, ';');
            std::getline(ss, hash, ';');
            std::getline(ss, roleStr, ';');
            if (!username.empty() && !hash.empty() && !roleStr.empty()) {
                User u;
                u.username = username;
                u.passwordHash = hash;
                u.role = roleFromString(roleStr);
                users[u.username] = u;
            }
        }
    }

    void saveUsers() {
        std::ofstream out(USER_FILE, std::ios::trunc);
        if (!out.is_open()) {
            std::cerr << "Error: Unable to write user file.\n";
            return;
        }
        for (const auto &pair : users) {
            const User &u = pair.second;
            out << u.username << ";" << u.passwordHash << ";" << roleToString(u.role) << "\n";
        }
    }

    void registerUserInteractive() {
        std::cout << "\n======= USER REGISTRATION =======\n";
        std::string username;
        while (true) {
            username = readNonEmptyLine("Choose a username: ");
            if (users.find(username) != users.end()) {
                std::cout << "Username already exists. Please choose another.\n";
            } else {
                break;
            }
        }
        std::string password = readNonEmptyLine("Choose a password: ");
        std::string confirm  = readNonEmptyLine("Confirm password: ");
        if (password != confirm) {
            std::cout << "Passwords do not match. Registration cancelled.\n";
            return;
        }

        User u;
        u.username = username;
        u.passwordHash = hashPassword(password);
        u.role = Role::USER; // new users are normal users by default
        users[u.username] = u;
        saveUsers();
        std::cout << "User '" << username << "' registered successfully. You can now log in.\n";
    }

    bool login(User &outUser) {
        std::cout << "\n======= LOGIN =======\n";
        for (int attempts = 0; attempts < 3; ++attempts) {
            std::string username = readNonEmptyLine("Username: ");
            std::string password = readNonEmptyLine("Password: ");

            auto it = users.find(username);
            if (it == users.end()) {
                std::cout << "Invalid username or password. Try again.\n";
                continue;
            }
            std::string hashed = hashPassword(password);
            if (hashed == it->second.passwordHash) {
                outUser = it->second;
                std::cout << "Login successful. Role: "
                          << (it->second.role == Role::ADMIN ? "ADMIN\n" : "USER\n");
                return true;
            } else {
                std::cout << "Invalid username or password. Try again.\n";
            }
        }
        std::cout << "Too many failed attempts. Returning to main menu.\n";
        return false;
    }
};

//transaction & tracker

struct Transaction {
    int id;
    std::string date;
    std::string category;
    std::string description;
    double amount;
};

class FinanceTracker {
private:
    std::unordered_map<int, Transaction> transactions; //hash table
    std::queue<int> recentTransactions;               //queue for recent transaction IDs
    int nextId = 1;

    void pushRecent(int id) {
        recentTransactions.push(id);
        while ((int)recentTransactions.size() > MAX_RECENT) {
            recentTransactions.pop();
        }
    }

    std::string serialize(const Transaction &t) {
        std::ostringstream oss;
        oss << t.id << "|" << t.date << "|" << t.category << "|"
            << t.description << "|" << t.amount;
        return oss.str();
    }

    bool deserialize(const std::string &line, Transaction &t) {
        std::stringstream ss(line);
        std::string idStr, amountStr;

        if (!std::getline(ss, idStr, '|')) return false;
        if (!std::getline(ss, t.date, '|')) return false;
        if (!std::getline(ss, t.category, '|')) return false;
        if (!std::getline(ss, t.description, '|')) return false;
        if (!std::getline(ss, amountStr, '|')) return false;

        try {
            t.id = std::stoi(idStr);
            t.amount = std::stod(amountStr);
        } catch (std::exception &) {
            return false;
        }
        return true;
    }

public:
    FinanceTracker() = default;

    void addTransaction() {
        std::cout << "=== Add Transaction ===\n";
        std::string date;
        while (true) {
            date = readNonEmptyLine("Enter date (YYYY-MM-DD): ");
            if (!isValidDate(date)) {
                std::cout << "Invalid date format. Please use YYYY-MM-DD.\n";
            } else break;
        }
        std::string category    = readNonEmptyLine("Enter category (e.g., Food, Rent): ");
        std::string description = readNonEmptyLine("Enter description: ");
        double amount           = readDouble("Enter amount: ");

        Transaction t;
        t.id          = nextId++;
        t.date        = date;
        t.category    = category;
        t.description = description;
        t.amount      = amount;

        transactions[t.id] = t;
        pushRecent(t.id);

        std::cout << "Transaction added with ID: " << t.id << "\n";
    }

    void listAllTransactions() const {
        std::cout << "=== All Transactions ===\n";
        if (transactions.empty()) {
            std::cout << "No transactions found.\n";
            return;
        }
        for (const auto &pair : transactions) {
            const Transaction &t = pair.second;
            std::cout << "ID: " << t.id
                      << " | Date: " << t.date
                      << " | Category: " << t.category
                      << " | Amount: " << t.amount
                      << "\n  Description: " << t.description << "\n";
        }
    }

    void searchByDate() const {
        std::cout << "=== Search by Date ===\n";
        std::string date = readNonEmptyLine("Enter date (YYYY-MM-DD): ");
        bool found = false;
        for (const auto &pair : transactions) {
            const Transaction &t = pair.second;
            if (t.date == date) {
                if (!found) std::cout << "Matching transactions:\n";
                found = true;
                std::cout << "ID: " << t.id
                          << " | Category: " << t.category
                          << " | Amount: " << t.amount
                          << " | Description: " << t.description << "\n";
            }
        }
        if (!found) {
            std::cout << "No transactions found for date: " << date << "\n";
        }
    }

    void searchByCategory() const {
        std::cout << "=== Search by Category ===\n";
        std::string category = readNonEmptyLine("Enter category: ");
        bool found = false;
        for (const auto &pair : transactions) {
            const Transaction &t = pair.second;
            if (t.category == category) {
                if (!found) std::cout << "Matching transactions:\n";
                found = true;
                std::cout << "ID: " << t.id
                          << " | Date: " << t.date
                          << " | Amount: " << t.amount
                          << " | Description: " << t.description << "\n";
            }
        }
        if (!found) {
            std::cout << "No transactions found for category: " << category << "\n";
        }
    }

    void showRecentTransactions() const {
        std::cout << "=== Recent Transactions (up to " << MAX_RECENT << ") ===\n";
        if (recentTransactions.empty()) {
            std::cout << "No recent transactions.\n";
            return;
        }
        std::queue<int> temp = recentTransactions;
        while (!temp.empty()) {
            int id = temp.front();
            temp.pop();
            auto it = transactions.find(id);
            if (it != transactions.end()) {
                const Transaction &t = it->second;
                std::cout << "ID: " << t.id
                          << " | Date: " << t.date
                          << " | Category: " << t.category
                          << " | Amount: " << t.amount
                          << " | Description: " << t.description << "\n";
            }
        }
    }

    void deleteTransactionById() {
        std::cout << "=== Delete Transaction (ADMIN only) ===\n";
        if (transactions.empty()) {
            std::cout << "No transactions to delete.\n";
            return;
        }
        int id = readIntInRange("Enter transaction ID to delete: ", 1, 1000000000);
        auto it = transactions.find(id);
        if (it == transactions.end()) {
            std::cout << "Transaction with ID " << id << " not found.\n";
            return;
        }
        transactions.erase(it);
        std::cout << "Transaction " << id << " deleted.\n";
    }

    void loadFromFile() {
        std::ifstream in(TRANSACTION_FILE);
        if (!in.is_open()) {
            std::cout << "(Info) No previous transaction file found. Starting fresh.\n";
            return;
        }
        std::string hexLine;
        int highestId = 0;
        int lineNumber = 0;
        while (std::getline(in, hexLine)) {
            ++lineNumber;
            hexLine = trim(hexLine);
            if (hexLine.empty()) continue;

            try {
                std::string cipher = fromHex(hexLine);
                std::string plain  = xorString(cipher, XOR_KEY);
                Transaction t;
                if (deserialize(plain, t)) {
                    transactions[t.id] = t;
                    highestId = std::max(highestId, t.id);
                } else {
                    std::cerr << "Warning: Failed to parse transaction on line "
                              << lineNumber << ". Skipping.\n";
                }
            } catch (std::exception &e) {
                std::cerr << "Error while reading transactions: " << e.what() << "\n";
            }
        }
        nextId = highestId + 1;
        std::cout << "Loaded " << transactions.size() << " transaction(s) from file.\n";
    }

    void saveToFile() {
        try {
            std::ofstream out(TRANSACTION_FILE, std::ios::trunc);
            if (!out.is_open()) {
                throw std::runtime_error("Unable to open transaction file for writing.");
            }
            for (const auto &pair : transactions) {
                const Transaction &t = pair.second;
                std::string plain  = serialize(t);
                std::string cipher = xorString(plain, XOR_KEY);
                std::string hex    = toHex(cipher);
                out << hex << "\n";
            }
            std::cout << "Transactions saved successfully.\n";
        } catch (std::exception &e) {
            std::cerr << "Error saving transactions: " << e.what() << "\n";
        }
    }

    //Export transactions to a CSV file
    void exportToCSV(const std::string &filename = CSV_EXPORT_FILE) const {
        try {
            std::ofstream out(filename, std::ios::trunc);
            if (!out.is_open()) {
                throw std::runtime_error("Unable to open CSV file for writing.");
            }
            out << "ID,Date,Category,Description,Amount\n";
            for (const auto &pair : transactions) {
                const Transaction &t = pair.second;
                // Very simple escaping: replace commas in description/category if needed
                std::string cat = t.category;
                std::string desc = t.description;
                for (char &c : cat)  if (c == ',') c = ';';
                for (char &c : desc) if (c == ',') c = ';';

                out << t.id << ","
                    << t.date << ","
                    << cat << ","
                    << desc << ","
                    << t.amount << "\n";
            }
            std::cout << "Transactions exported to '" << filename << "'.\n";
        } catch (std::exception &e) {
            std::cerr << "Error exporting CSV: " << e.what() << "\n";
        }
    }
};

//menus

void showMainEntryMenu() {
    std::cout << "\n=========== WELCOME ===========\n";
    std::cout << "1. Login\n";
    std::cout << "2. Register new user\n";
    std::cout << "0. Exit\n";
    std::cout << "===============================\n";
}

void showAppMenu(const User &loggedInUser) {
    std::cout << "\n=========== PERSONAL FINANCE TRACKER ===========\n";
    std::cout << "Logged in as: " << loggedInUser.username
              << " (" << (loggedInUser.role == Role::ADMIN ? "ADMIN" : "USER") << ")\n";
    std::cout << "1. Add Transaction\n";
    std::cout << "2. View All Transactions\n";
    std::cout << "3. Search Transactions by Date\n";
    std::cout << "4. Search Transactions by Category\n";
    std::cout << "5. Show Recent Transactions\n";
    std::cout << "6. Export Transactions to CSV\n";
    if (loggedInUser.role == Role::ADMIN) {
        std::cout << "7. Delete Transaction (ADMIN only)\n";
    }
    std::cout << "0. Exit\n";
    std::cout << "===============================================\n";
}

int main() {
    AuthManager auth;
    User currentUser;

    while (true) {
        showMainEntryMenu();
        int entryChoice = readIntInRange("Enter your choice: ", 0, 2);
        if (entryChoice == 0) {
            std::cout << "Goodbye!\n";
            return 0;
        } else if (entryChoice == 2) {
            auth.registerUserInteractive();
            continue;
        } else if (entryChoice == 1) {
            if (auth.login(currentUser)) {
                break;
            } else {
                //login failed 3 times; go back to entry menu
                continue;
            }
        }
    }

    FinanceTracker tracker;
    tracker.loadFromFile();

    while (true) {
        showAppMenu(currentUser);
        int maxOption = (currentUser.role == Role::ADMIN) ? 7 : 6;
        int choice = readIntInRange("Enter your choice: ", 0, maxOption);

        switch (choice) {
            case 1:
                tracker.addTransaction();
                break;
            case 2:
                tracker.listAllTransactions();
                break;
            case 3:
                tracker.searchByDate();
                break;
            case 4:
                tracker.searchByCategory();
                break;
            case 5:
                tracker.showRecentTransactions();
                break;
            case 6:
                tracker.exportToCSV();
                break;
            case 7:
                if (currentUser.role == Role::ADMIN) {
                    tracker.deleteTransactionById();
                } else {
                    std::cout << "Unauthorized option.\n";
                }
                break;
            case 0:
                std::cout << "Exiting and saving data...\n";
                tracker.saveToFile();
                return 0;
            default:
                std::cout << "Invalid choice.\n";
                break;
        }
    }

    return 0;
}


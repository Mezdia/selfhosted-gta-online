#pragma once

#include <string>
#include <vector>

struct sqlite3;

namespace lso::db {

// Opens (and if needed creates/migrates/seeds) the embedded SQLite database.
// The handle is process-global and guarded internally by SQLite's own locking;
// callers use it directly with prepared statements.
class Database {
public:
    static Database& instance();

    bool open(const std::string& file);
    bool isOpen() const { return handle_ != nullptr; }
    sqlite3* handle() { return handle_; }

    // Migrates to the latest schema version and seeds content data when empty.
    bool migrate();
    bool seed();

private:
    Database() = default;
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    sqlite3* handle_ = nullptr;
};

// Executes all statements of a script (naive ';' splitting is NOT used; the
// schema is executed with sqlite3_exec which handles embedded semicolons).
bool execScript(sqlite3* db, const std::string& sql);

// Convenience single-value query helpers used by handlers.
bool queryTextExists(sqlite3* db, const char* sql, const std::string& param);
std::string queryText(sqlite3* db, const char* sql, const std::string& param);

} // namespace lso::db

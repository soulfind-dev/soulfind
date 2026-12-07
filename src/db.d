// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.db;
@safe:

import soulfind.defines : blue, default_max_users, default_motd, default_port,
                          default_private_mode, log_db, max_room_tickers, norm,
                          RoomMemberType, RoomTicker, RoomType,
                          SearchFilterType, UserStats;
import std.array : Appender;
import std.conv : ConvException, text, to;
import std.datetime : Clock, Duration, SysTime, UTC;
import std.file : exists, remove, rename;
import std.path : absolutePath, buildNormalizedPath;
import std.stdio : writeln;
import std.string : fromStringz, join, toStringz;

extern (C) {
    // Manual definitions due to etc.c.sqlite3 bindings being out of date, or
    // missing in certain GDC versions.
    // https://github.com/dlang/phobos/blob/HEAD/etc/c/sqlite3.d

    immutable(char)* sqlite3_libversion();

    enum
    {
        SQLITE_OK                       = 0,
        SQLITE_ROW                      = 100,
        SQLITE_DONE                     = 101
    }

    enum
    {
        SQLITE_CONFIG_SINGLETHREAD      = 1
    }

    enum
    {
        SQLITE_DBCONFIG_ENABLE_TRIGGER  = 1003,
        SQLITE_DBCONFIG_DEFENSIVE       = 1010,
        SQLITE_DBCONFIG_ENABLE_VIEW     = 1015,
        SQLITE_DBCONFIG_TRUSTED_SCHEMA  = 1017
    }

    struct sqlite3;
    int sqlite3_initialize();
    int sqlite3_shutdown();
    int sqlite3_config(int, ...);
    int sqlite3_db_config(sqlite3*, int op, ...);
    int sqlite3_changes(sqlite3*);

    int sqlite3_open(const(char)*filename, sqlite3 **ppDb);
    int sqlite3_close(sqlite3 *);
    int sqlite3_extended_errcode(sqlite3 *db);
    const(char)* sqlite3_errmsg(sqlite3*);
    const(char)* sqlite3_errstr(int);

    struct sqlite3_stmt;
    int sqlite3_prepare_v2(
        sqlite3 *db, const(char)*zSql, int nByte, sqlite3_stmt **ppStmt,
        const(char*)*pzTail
    );
    int sqlite3_bind_null(sqlite3_stmt*, int);
    int sqlite3_bind_text(
        sqlite3_stmt*, int, const char*, int n, void function (void*)
    );
    int sqlite3_column_count(sqlite3_stmt *pStmt);
    int sqlite3_step(sqlite3_stmt*);
    const (char)* sqlite3_column_text(sqlite3_stmt*, int iCol);
    int sqlite3_finalize(sqlite3_stmt *pStmt);
}

enum users_table           = "users";
enum config_table          = "config";
enum rooms_table           = "rooms";
enum room_members_table    = "room_members";
enum tickers_table         = "tickers";
enum search_filters_table  = "search_filters";
enum search_term_table     = "temp.search_term";

final class DatabaseException : Exception
{
    this(string msg, string file = __FILE__, size_t line = __LINE__)
    {
        super(msg, file, line);
    }
}

final class Database
{
    private sqlite3* db;
    private string db_filename;


    this(string filename)
    {
        this.db_filename = filename.absolutePath.buildNormalizedPath;

        if (log_db) {
            writeln("[DB] Using SQLite ", sqlite_version);
            writeln("[DB] Using database: ", db_filename);
        }

        // Soulfind is single-threaded. Disable SQLite mutexes for a slight
        // performance improvement.
        config(SQLITE_CONFIG_SINGLETHREAD);

        initialize();
        open(db_filename);

        // https://www.sqlite.org/security.html
        db_config(SQLITE_DBCONFIG_DEFENSIVE, 1);
        db_config(SQLITE_DBCONFIG_ENABLE_TRIGGER, 0);
        db_config(SQLITE_DBCONFIG_ENABLE_VIEW, 0);
        db_config(SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0);

        query("PRAGMA journal_mode = WAL;");
        query("PRAGMA synchronous = NORMAL;");
        query("PRAGMA temp_store = MEMORY;");
        query("PRAGMA foreign_keys = ON;");
        query("PRAGMA secure_delete = ON;");
        query("PRAGMA busy_timeout = 5000;");  // 5 seconds
        query("PRAGMA page_size = 4096;");
        query("PRAGMA wal_autocheckpoint = 5000;");

        check_integrity();

        enum users_table_sql = (
            "CREATE TABLE IF NOT EXISTS " ~ users_table ~
            "(username TEXT PRIMARY KEY," ~
            " password TEXT NOT NULL," ~
            " speed INTEGER," ~
            " files INTEGER," ~
            " folders INTEGER," ~
            " banned INTEGER," ~
            " privileges INTEGER," ~
            " admin INTEGER," ~
            " unsearchable INTEGER" ~
            ") WITHOUT ROWID;"
        );

        enum rooms_table_sql = (
            "CREATE TABLE IF NOT EXISTS " ~ rooms_table ~
            "(room TEXT PRIMARY KEY," ~
            " type INTEGER NOT NULL," ~
            " owner TEXT," ~
            " FOREIGN KEY(owner) REFERENCES " ~ users_table ~ "(username) " ~
            "ON UPDATE CASCADE ON DELETE CASCADE" ~
            ") WITHOUT ROWID;"
        );

        enum room_members_sql = (
            "CREATE TABLE IF NOT EXISTS " ~ room_members_table ~
            "(room TEXT," ~
            " username TEXT," ~
            " type INTEGER NOT NULL," ~
            " PRIMARY KEY(room, username)," ~
            " FOREIGN KEY(room) REFERENCES " ~ rooms_table ~ "(room) " ~
            "ON UPDATE CASCADE ON DELETE CASCADE," ~
            " FOREIGN KEY(username)" ~
            " REFERENCES " ~ users_table ~ "(username) " ~
            "ON UPDATE CASCADE ON DELETE CASCADE" ~
            ") WITHOUT ROWID;"
        );

        enum tickers_table_sql = (
            "CREATE TABLE IF NOT EXISTS " ~ tickers_table ~
            "(room TEXT," ~
            " username TEXT," ~
            " content TEXT NOT NULL," ~
            " PRIMARY KEY(room, username)," ~
            " FOREIGN KEY(room) REFERENCES " ~ rooms_table ~ "(room) " ~
            "ON UPDATE CASCADE ON DELETE CASCADE," ~
            " FOREIGN KEY(username)" ~
            " REFERENCES " ~ users_table ~ "(username) " ~
            "ON UPDATE CASCADE ON DELETE CASCADE" ~
            ");"
        );

        enum search_filters_table_sql = (
            "CREATE TABLE IF NOT EXISTS " ~ search_filters_table ~
            "(type INTEGER," ~
            " phrase TEXT," ~
            " PRIMARY KEY (type, phrase)" ~
            ") WITHOUT ROWID;"
        );

        enum search_term_table_sql = (
            "CREATE VIRTUAL TABLE " ~ search_term_table ~
            " USING fts5(term);"
        );

        enum rooms_type_index_sql = (
            "CREATE INDEX IF NOT EXISTS " ~ rooms_table ~ "_type_index" ~
            " ON " ~ rooms_table ~ "(type);"
        );

        enum rooms_owner_type_index_sql = (
            "CREATE INDEX IF NOT EXISTS " ~ rooms_table ~ "_owner_type_index" ~
            " ON " ~ rooms_table ~ "(owner, type);"
        );

        query(users_table_sql);
        query(rooms_table_sql);
        query(room_members_sql);
        query(tickers_table_sql);
        query(search_filters_table_sql);
        query(search_term_table_sql);
        query(rooms_type_index_sql);
        query(rooms_owner_type_index_sql);
        add_new_columns();
        init_config();

        query("PRAGMA optimize=0x10002;");  // =all tables
    }

    ~this()
    {
        if (log_db) writeln("[DB] Shutting down...");
        close();
        shutdown();
    }


    // Integrity

    private void check_integrity()
    {
        bool integrity_success;
        if (log_db) writeln("[DB] Checking database integrity");

        foreach (ref record; query("PRAGMA integrity_check;")) {
            const result = record[0];
            if (result == "ok") {
                integrity_success = true;
                if (log_db) writeln("[DB] Integrity check result: ", result);
                continue;
            }
            integrity_success = false;
            writeln("[DB] Integrity issue detected: ", result);
        }
        foreach (ref record; query("PRAGMA foreign_key_check;")) {
            integrity_success = false;
            writeln("[DB] Foreign key issue detected: ", record.join(", "));
        }

        if (!integrity_success) raise_sql_error();
    }


    // Migration

    private void add_new_columns()
    {
        // Temporary migration code to add new columns
        enum sql = "PRAGMA table_info(" ~ users_table ~ ");";
        const columns = query(sql);
        bool has_admin;
        bool has_unsearchable;

        foreach (ref column; columns) {
            if (column.length < 1)
                continue;

            if (column[1] == "admin") {
                has_admin = true;
                continue;
            }

            if (column[1] == "unsearchable") {
                has_unsearchable = true;
                continue;
            }
        }

        if (!has_admin) {
            enum admin_sql = (
                "ALTER TABLE " ~ users_table ~ " ADD COLUMN admin INTEGER;"
            );
            query(admin_sql);
        }

        if (!has_unsearchable) {
            enum unsearchable_sql = (
                "ALTER TABLE " ~ users_table ~
                " ADD COLUMN unsearchable INTEGER;"
            );
            query(unsearchable_sql);
        }
    }


    // Backup

    bool backup(string filename)
    {
        const normalized_filename = filename.absolutePath.buildNormalizedPath;
        if (normalized_filename == db_filename) {
            writeln("Backup path must not match the main database path");
            return false;
        }

        const tmp_filename = normalized_filename ~ ".tmp";
        enum sql = "VACUUM INTO ?;";
        string[1] parameters = [tmp_filename];

        try {
            if (exists(tmp_filename)) remove(tmp_filename);
            query(sql, parameters);
            rename(tmp_filename, normalized_filename);

            writeln("Database backed up to ", normalized_filename);
        }
        catch (Exception e) {
            writeln(
                "Failed to back up database to ", normalized_filename, ": ",
                e.msg
            );
            return false;
        }
        return true;
    }


    // Config

    private void init_config()
    {
        enum sql = (
            "CREATE TABLE IF NOT EXISTS " ~ config_table ~
            "(option TEXT PRIMARY KEY," ~
            " value" ~
            ") WITHOUT ROWID;"
        );
        query(sql);

        if (get_config_value("port") is null)
            set_server_port(default_port);

        if (get_config_value("max_users") is null)
            set_server_max_users(default_max_users);

        if (get_config_value("private_mode") is null)
            set_server_private_mode(default_private_mode);

        if (get_config_value("motd") is null)
            set_server_motd(default_motd);
    }

    private string get_config_value(string option)
    {
        enum sql = (
            "SELECT value FROM " ~ config_table ~ " WHERE option = ?;"
        );
        string[1] parameters = [option];
        const res = query(sql, parameters);
        return res.length > 0 ? res[0][0] : null;
    }

    private void set_config_value(string option, string value)
    {
        enum sql = (
            "INSERT INTO " ~ config_table ~ "(option, value) VALUES(?, ?)" ~
            " ON CONFLICT(option) DO UPDATE SET value = excluded.value;"
        );
        string[2] parameters = [option, value];
        query(sql, parameters);

        if (log_db) writeln(
            "[DB] Updated config value ", option, " to ", value
        );
    }

    ushort server_port()
    {
        ushort port = default_port;
        const config_value = get_config_value("port");

        if (config_value !is null)
            try port = config_value.to!ushort; catch (ConvException) {}

        return port;
    }

    void set_server_port(ushort port)
    {
        set_config_value("port", port.text);
    }

    uint server_max_users()
    {
        uint max_users = default_max_users;
        const config_value = get_config_value("max_users");

        if (config_value !is null)
            try max_users = config_value.to!uint; catch (ConvException) {}

        return max_users;
    }

    void set_server_max_users(uint num_users)
    {
        set_config_value("max_users", num_users.text);
    }

    bool server_private_mode()
    {
        bool private_mode = default_private_mode;
        const config_value = get_config_value("private_mode");

        if (config_value == "0")       private_mode = false;
        else if (config_value == "1")  private_mode = true;

        return private_mode;
    }

    void set_server_private_mode(bool private_mode)
    {
        set_config_value("private_mode", private_mode ? "1" : "0");
    }

    string server_motd()
    {
        string motd = default_motd;
        const config_value = get_config_value("motd");

        if (config_value !is null)
            motd = config_value;

        return motd;
    }

    void set_server_motd(string motd)
    {
        set_config_value("motd", motd);
    }


    // Search Filters

    bool filter_search_phrase(SearchFilterType type)(string phrase)
    {
        enum sql = (
            "INSERT OR IGNORE INTO " ~
            search_filters_table ~ "(type, phrase) VALUES(?, ?);"
        );
        string[2] parameters = [(cast(uint) type).text, phrase];
        query(sql, parameters);

        if (log_db) writeln(
            "[DB] Filtered search phrase ", phrase, " ",
            type == SearchFilterType.server ? "server" : "client", "-side"
        );
        return true;
    }

    bool unfilter_search_phrase(SearchFilterType type)(string phrase)
    {
        enum sql = (
            "DELETE FROM " ~ search_filters_table ~
            " WHERE type = ? AND phrase = ?;"
        );
        string[2] parameters = [(cast(uint) type).text, phrase];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Unfiltered search phrase ", phrase, " ",
            type == SearchFilterType.server ? "server" : "client", "-side"
        );
        return true;
    }

    bool set_user_unsearchable(string username)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET unsearchable = 1" ~
            " WHERE username = ?;"
        );
        string[1] parameters = [username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Made user ", blue, username, norm, " unsearchable"
        );
        return true;
    }

    bool set_user_searchable(string username)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET unsearchable = null" ~
            " WHERE username = ? AND CAST(unsearchable AS INTEGER) > 0;"
        );
        string[1] parameters = [username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Made user ", blue, username, norm, " searchable"
        );
        return true;
    }

    string[] search_filters(SearchFilterType type)()
    {
        enum sql = (
            "SELECT phrase FROM " ~ search_filters_table ~ " WHERE type = ?;"
        );
        string[1] parameters = [(cast(uint) type).text];

        Appender!(string[]) phrases;
        foreach (ref record; query(sql, parameters))
            phrases ~= record[0];

        return phrases[];
    }

    size_t num_search_filters(SearchFilterType type)()
    {
        enum sql = (
            "SELECT COUNT(1) FROM " ~ search_filters_table ~ " WHERE type = ?;"
        );
        string[1] parameters = [(cast(uint) type).text];
        return query(sql, parameters)[0][0].to!size_t;
    }

    bool is_search_term_filtered(string search_term)
    {
        // For each filtered phrase, check if its words are present anywhere
        // in the search term
        enum insert_sql = (
            "REPLACE INTO " ~ search_term_table ~
            "(rowid, term) VALUES (1, ?);"
        );
        enum query_sql = (
            "SELECT 1" ~
            " FROM " ~ search_filters_table ~
            " WHERE type = ? AND phrase NOT LIKE '%  %' AND EXISTS(" ~
            "  SELECT 1" ~
            "  FROM " ~ search_term_table ~
            "  WHERE term MATCH" ~
            "  '\"' ||" ~
            "   REPLACE(" ~
            "    REPLACE(" ~ search_filters_table ~ ".phrase, '\"', '\"\"')," ~
            "    ' '," ~
            "    '\" AND \"'" ~
            "   )" ~
            "  || '\"'" ~
            " );"
        );
        string[1] insert_parameters = [search_term];
        string[1] query_parameters = [
            (cast(uint) SearchFilterType.server).text
        ];
        query(insert_sql, insert_parameters);
        return query(query_sql, query_parameters).length > 0;
    }

    bool is_user_unsearchable(string username)
    {
        enum sql = (
            "SELECT 1 FROM " ~ users_table ~
            " WHERE username = ? AND unsearchable = 1;"
        );
        string[1] parameters = [username];
        const res = query(sql, parameters);
        return res.length > 0;
    }


    // Users

    bool add_user(string username, string hash)
    {
        enum sql = (
            "INSERT OR IGNORE INTO " ~ users_table ~ "(username, password)" ~
            " VALUES(?, ?);"
        );
        string[2] parameters = [username, hash];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        query("PRAGMA optimize;");
        if (log_db) writeln("[DB] Added new user ", blue, username, norm);
        return true;
    }

    bool del_user(string username)
    {
        enum sql = "DELETE FROM " ~ users_table ~ " WHERE username = ?;";
        string[1] parameters = [username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Removed user ", blue, username, norm);
        return true;
    }

    string user_password_hash(string username)
    {
        enum sql = (
            "SELECT password FROM " ~ users_table ~ " WHERE username = ?;"
        );
        string[1] parameters = [username];
        return query(sql, parameters)[0][0];
    }

    bool update_user_password(string username, string hash)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET password = ? WHERE username = ?;"
        );
        string[2] parameters = [hash, username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Updated user ", blue, username, norm, "'s password"
        );
        return true;
    }

    bool user_exists(string username)
    {
        enum sql = (
            "SELECT 1 FROM " ~ users_table ~ " WHERE username = ?;"
        );
        string[1] parameters = [username];
        return query(sql, parameters).length > 0;
    }

    bool add_admin(string username, Duration duration)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET admin = ? WHERE username = ?;"
        );
        const admin_until = duration != Duration.max ?
            Clock.currTime.toUnixTime + duration.total!"seconds" :
            long.max;

        string[2] parameters = [admin_until.text, username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Added admin ", blue, username, norm);
        return true;
    }

    bool del_admin(string username)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET admin = null" ~
            " WHERE username = ? AND CAST(admin AS INTEGER) > 0;"
        );
        string[1] parameters = [username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Removed admin ", blue, username, norm);
        return true;
    }

    SysTime admin_until(string username)
    {
        enum sql = (
            "SELECT admin FROM " ~ users_table ~ " WHERE username = ?;"
        );
        string[1] parameters = [username];
        const res = query(sql, parameters);
        long admin_until;

        if (res.length > 0) {
            try admin_until = res[0][0].to!long;
            catch (ConvException) {}
        }

        if (admin_until == 0)
            return SysTime.init;

        if (admin_until >= SysTime.max.toUnixTime)
            return SysTime.max;

        return SysTime.fromUnixTime(admin_until, UTC());
    }

    bool add_user_privileges(string username, Duration duration)
    {
        enum sql = (
            "UPDATE " ~ users_table ~
            " SET privileges = CASE" ~
            "  WHEN CAST(privileges AS INTEGER) > ? THEN privileges ELSE ?" ~
            " END + ?" ~
            " WHERE username = ?;"
        );
        const now = Clock.currTime.toUnixTime.text;
        const seconds = duration.total!"seconds".text;
        string[4] parameters = [now, now, seconds, username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Added privileges to user ", blue, username, norm
        );
        return true;
    }

    bool remove_user_privileges(string username, Duration duration)
    {
        enum sql = (
            "UPDATE " ~ users_table ~
            " SET privileges = CASE" ~
            "  WHEN privileges > ? + ? THEN privileges - ? ELSE ?" ~
            " END " ~
            " WHERE username = ? AND CAST(privileges AS INTEGER) > ?;"
        );
        const now = Clock.currTime.toUnixTime.text;
        const seconds = duration.total!"seconds".text;
        string[6] parameters = [now, seconds, seconds, now, username, now];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) {
            if (duration != Duration.max)
                writeln(
                    "[DB] Removed some privileges from user ", blue, username,
                    norm
                );
            else
                writeln(
                    "[DB] Removed all privileges from user ", blue, username,
                    norm
                );
        }
        return true;
    }

    SysTime user_privileged_until(string username)
    {
        enum sql = (
            "SELECT privileges FROM " ~ users_table ~ " WHERE username = ?;"
        );
        string[1] parameters = [username];
        const res = query(sql, parameters);
        long privileged_until;

        if (res.length > 0) {
            try privileged_until = res[0][0].to!long;
            catch (ConvException) {}
        }

        if (privileged_until == 0)
            return SysTime.init;

        if (privileged_until >= SysTime.max.toUnixTime)
            return SysTime.max;

        return SysTime.fromUnixTime(privileged_until, UTC());
    }

    bool ban_user(string username, Duration duration)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET banned = ? WHERE username = ?;"
        );
        const banned_until = duration != Duration.max ?
            Clock.currTime.toUnixTime + duration.total!"seconds" :
            long.max;

        string[2] parameters = [banned_until.text, username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Banned user ", blue, username, norm);
        return true;
    }

    bool unban_user(string username)
    {
        enum sql = (
            "UPDATE " ~ users_table ~ " SET banned = null" ~
            " WHERE username = ? AND CAST(banned AS INTEGER) > 0;"
        );
        string[1] parameters = [username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Unbanned user ", blue, username, norm);
        return true;
    }

    SysTime user_banned_until(string username)
    {
        enum sql = (
            "SELECT banned FROM " ~ users_table ~ " WHERE username = ?;"
        );
        string[1] parameters = [username];
        const res = query(sql, parameters);
        long banned_until;

        if (res.length > 0) {
            try banned_until = res[0][0].to!long;
            catch (ConvException) {}
        }

        if (banned_until == 0)
            return SysTime.init;

        if (banned_until >= SysTime.max.toUnixTime)
            return SysTime.max;

        return SysTime.fromUnixTime(banned_until, UTC());
    }

    UserStats user_stats(string username)
    {
        enum sql = (
            "SELECT speed,files,folders" ~
            " FROM " ~ users_table ~
            " WHERE username = ?;"
        );
        string[1] parameters = [username];
        const res = query(sql, parameters);
        UserStats user_stats;

        if (res.length > 0) {
            const record                   = res[0];
            user_stats.exists              = true;

            try user_stats.upload_speed    = record[0].to!uint;
            catch (ConvException) {}

            try user_stats.num_files       = record[1].to!uint;
            catch (ConvException) {}

            try user_stats.num_folders     = record[2].to!uint;
            catch (ConvException) {}
        }
        return user_stats;
    }

    bool user_update_stats(string username, UserStats stats)
    {
        if (stats.updating_speed && stats.updating_shared) {
            enum sql = (
                "UPDATE " ~ users_table ~
                " SET speed = ?, files = ?, folders = ? WHERE username = ?;"
            );
            string[4] parameters = [
                stats.upload_speed > 0 ? stats.upload_speed.text : null,
                stats.num_files > 0 ? stats.num_files.text : null,
                stats.num_folders > 0 ? stats.num_folders.text : null,
                username
            ];
            query(sql, parameters);
        }
        else if (stats.updating_speed) {
            enum sql = (
                "UPDATE " ~ users_table ~ " SET speed = ? WHERE username = ?;"
            );
            string[2] parameters = [
                stats.upload_speed > 0 ? stats.upload_speed.text : null,
                username
            ];
            query(sql, parameters);
        }
        else if (stats.updating_shared) {
            enum sql = (
                "UPDATE " ~ users_table ~
                " SET files = ?, folders = ? WHERE username = ?;"
            );
            string[3] parameters = [
                stats.num_files > 0 ? stats.num_files.text : null,
                stats.num_folders > 0 ? stats.num_folders.text : null,
                username
            ];
            query(sql, parameters);
        }
        else
            return false;

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Updated user ", blue, username, norm, "'s stats"
        );
        return true;
    }

    string[] usernames(string field = null, ulong min = 1,
                       ulong max = ulong.max)
    {
        string[][] res;

        if (field.length > 0) {
            const sql = (
                "SELECT username FROM " ~ users_table ~
                " WHERE " ~ field ~ " BETWEEN ? AND ?;"
            );
            string[2] parameters = [min.text, max.text];
            res = query(sql, parameters);
        }
        else {
            enum sql = "SELECT username FROM " ~ users_table ~ ";";
            res = query(sql);
        }

        Appender!(string[]) usernames;
        foreach (ref record; res) usernames ~= record[0];
        return usernames[];
    }

    size_t num_users(string field = null, ulong min = 1, ulong max = ulong.max)
    {
        string[][] res;

        if (field.length > 0) {
            const sql = (
                "SELECT COUNT(1) FROM " ~ users_table ~
                " WHERE " ~ field ~ " BETWEEN ? AND ?;"
            );
            string[2] parameters = [min.text, max.text];
            res = query(sql, parameters);
        }
        else {
            enum sql = "SELECT COUNT(1) FROM " ~ users_table ~ ";";
            res = query(sql);
        }
        return res[0][0].to!size_t;
    }


    // Rooms

    bool add_room(string room_name, string owner = null)
    {
        enum sql = (
            "INSERT OR IGNORE INTO " ~ rooms_table ~
            "(room, type, owner) VALUES(?, ?, ?);"
        );
        const type = owner !is null ? RoomType._private : RoomType._public;
        string[3] parameters = [room_name, (cast(int) type).text, owner];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Added room ", blue, room_name, norm);
        return true;
    }

    bool del_room(string room_name)
    {
        // Only remove public rooms with no tickers
        enum sql = (
            "DELETE FROM " ~ rooms_table ~
            " WHERE room = ? AND (" ~
            "  type != ? OR NOT EXISTS (" ~
            "   SELECT 1 FROM " ~ tickers_table ~
            "   WHERE room = " ~ rooms_table ~ ".room" ~
            "  )" ~
            " );"
        );
        string[2] parameters = [room_name, (cast(int) RoomType._public).text];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln("[DB] Removed room ", blue, room_name, norm);
        return true;
    }

    RoomType get_room_type(string room_name)
    {
        enum sql = (
            "SELECT type FROM " ~ rooms_table ~ " WHERE room = ?;"
        );
        string[1] parameters = [room_name];
        const res = query(sql, parameters);
        if (res.length > 0)
            return cast(RoomType) res[0][0].to!int;
        return RoomType.non_existent;
    }

    string[] public_rooms()
    {
        enum sql = (
            "SELECT r.room FROM " ~ rooms_table ~ " r" ~
            " WHERE r.type = ?;"
        );
        string[1] parameters = [(cast(uint) RoomType._public).text];

        Appender!(string[]) rooms;
        foreach (ref record; query(sql, parameters)) rooms ~= record[0];
        return rooms[];
    }

    string[] owned_rooms(string username)
    {
        enum sql = (
            "SELECT r.room FROM " ~ rooms_table ~ " r" ~
            " WHERE r.type != ? AND r.owner = ?;"
        );
        string[2] parameters = [(cast(uint) RoomType._public).text, username];
        const res = query(sql, parameters);

        Appender!(string[]) rooms;
        foreach (ref record; res) rooms ~= record[0];
        return rooms[];
    }

    string[] member_rooms(RoomMemberType type)(string username)
    {
        string[][] res;

        if (type != RoomMemberType.any) {
            enum sql = (
                "SELECT r.room FROM " ~ rooms_table ~ " r" ~
                " JOIN " ~ room_members_table ~ " m ON r.room = m.room" ~
                " WHERE r.type != ? AND m.username = ? AND m.type = ?;"
            );
            string[3] parameters = [
                (cast(uint) RoomType._public).text, username,
                (cast(uint) type).text
            ];
            res = query(sql, parameters);
        }
        else {
            enum sql = (
                "SELECT r.room FROM " ~ rooms_table ~ " r" ~
                " JOIN " ~ room_members_table ~ " m ON r.room = m.room" ~
                " WHERE r.type != ? AND m.username = ?;"
            );
            string[2] parameters = [
                (cast(uint) RoomType._public).text, username
            ];
            res = query(sql, parameters);
        }

        Appender!(string[]) rooms;
        foreach (ref record; res) rooms ~= record[0];
        return rooms[];
    }

    bool grant_room_membership(string room_name, string username)
    {
        enum sql = (
            "INSERT OR IGNORE INTO " ~ room_members_table ~
            "(room, username, type) VALUES(?, ?, ?);"
        );
        string[3] parameters = [
            room_name, username, (cast(int) RoomMemberType.normal).text
        ];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Added member ", blue, username, norm, " to room ",
            blue, room_name, norm
        );
        return true;
    }

    bool revoke_room_membership(string room_name, string username)
    {
        enum sql = (
            "DELETE FROM " ~ room_members_table ~
            " WHERE room = ? AND username = ? AND type != ?;"
        );
        string[3] parameters = [
            room_name, username, (cast(int) RoomMemberType.operator).text
        ];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Removed member ", blue, username, norm, " from room ",
            blue, room_name, norm
        );
        return true;
    }

    bool grant_room_operatorship(string room_name, string username)
    {
        enum sql = (
            "UPDATE " ~ room_members_table ~ " SET type = ?" ~
            " WHERE room = ? AND username = ? AND type != ?;"
        );
        enum type = (cast(int) RoomMemberType.operator).text;
        string[4] parameters = [type, room_name, username, type];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Granted user ", blue, username, norm,
            " operatorship in room ", blue, room_name, norm
        );
        return true;
    }

    bool revoke_room_operatorship(string room_name, string username)
    {
        enum sql = (
            "UPDATE " ~ room_members_table ~ " SET type = ?" ~
            " WHERE room = ? AND username = ? AND type = ?;"
        );
        enum new_type = (cast(int) RoomMemberType.normal).text;
        enum old_type = (cast(int) RoomMemberType.operator).text;
        string[4] parameters = [new_type, room_name, username, old_type];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Revoked user ", blue, username, norm,
            "'s operatorship in room ", blue, room_name, norm
        );
        return true;
    }

    bool can_access_room(string room_name, string username)
    {
        enum sql = (
            "SELECT 1 FROM " ~ rooms_table ~ " WHERE room = ? AND owner = ?" ~
            " UNION ALL " ~
            "SELECT 1 FROM " ~ room_members_table ~
            " WHERE room = ? AND username = ?;"
        );
        string[4] parameters = [room_name, username, room_name, username];
        const res = query(sql, parameters);
        return res.length > 0;
    }

    string get_room_owner(string room_name)
    {
        enum sql = (
            "SELECT owner FROM " ~ rooms_table ~
            " WHERE room = ? AND type = ?;"
        );
        string[2] parameters = [room_name, (cast(int) RoomType._private).text];
        const res = query(sql, parameters);
        return res.length > 0 ? res[0][0] : null;
    }

    RoomMemberType get_room_member_type(string room_name, string username)
    {
        enum sql = (
            "SELECT m.type FROM " ~ room_members_table ~ " m" ~
            " JOIN " ~ rooms_table ~ " r ON m.room = r.room" ~
            " WHERE r.room = ? AND r.type = ? AND m.username = ?;"
        );
        string[3] parameters = [
            room_name, (cast(int) RoomType._private).text, username
        ];
        const res = query(sql, parameters);
        if (res.length > 0)
            return cast(RoomMemberType) res[0][0].to!int;
        return RoomMemberType.non_existent;
    }

    string[] room_members(RoomMemberType type)(string room_name)
    {
        string[][] res;

        if (type != RoomMemberType.any) {
            enum sql = (
                "SELECT m.username FROM " ~ room_members_table ~ " m" ~
                " JOIN " ~ rooms_table ~ " r ON m.room = r.room" ~
                " WHERE r.room = ? AND r.type = ? AND m.type = ?;"
            );
            string[3] parameters = [
                room_name, (cast(int) RoomType._private).text,
                (cast(int) type).text
            ];
            res = query(sql, parameters);
        }
        else {
            enum sql = (
                "SELECT m.username FROM " ~ room_members_table ~ " m" ~
                " JOIN " ~ rooms_table ~ " r ON m.room = r.room" ~
                " WHERE r.room = ? AND r.type = ?;"
            );
            string[2] parameters = [
                room_name, (cast(int) RoomType._private).text
            ];
            res = query(sql, parameters);
        }

        Appender!(string[]) members;
        foreach (ref record; res) members ~= record[0];
        return members[];
    }

    bool add_ticker(string room_name, string username, string content)
    {
        enum check_sql = (
            "SELECT 1 FROM " ~ tickers_table ~
            " WHERE room = ? AND username = ? AND content = ?;"
        );
        enum add_sql = (
            "REPLACE INTO " ~ tickers_table ~
            "(room, username, content) VALUES(?, ?, ?);"
        );
        string[3] parameters = [room_name, username, content];
        const res = query(check_sql, parameters);

        if (res.length > 0)
            return false;

        query(add_sql, parameters);
        if (log_db) writeln(
            "[DB] Added user ", blue, username, norm, "'s ticker to room ",
            blue, room_name, norm
        );
        return true;
    }

    bool del_ticker(string room_name, string username)
    {
        enum sql = (
            "DELETE FROM " ~ tickers_table ~
            " WHERE room = ? AND username = ?;"
        );
        string[2] parameters = [room_name, username];
        query(sql, parameters);

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Removed user ", blue, username, norm, "'s ticker from room ",
            blue, room_name, norm
        );
        return true;
    }

    bool del_user_tickers(RoomType type)(string username)
    {
        if (type != RoomType.any) {
            enum sql = (
                "DELETE FROM " ~ tickers_table ~ " WHERE rowid IN (" ~
                " SELECT t.rowid FROM " ~ tickers_table ~ " t" ~
                " JOIN " ~ rooms_table ~ " r ON t.room = r.room" ~
                " WHERE t.username = ? AND r.type = ?);"
            );
            string[2] parameters = [username, (cast(int) type).text];
            query(sql, parameters);
        }
        else {
            enum sql = (
                "DELETE FROM " ~ tickers_table ~ " WHERE rowid IN (" ~
                " SELECT t.rowid FROM " ~ tickers_table ~ " t" ~
                " JOIN " ~ rooms_table ~ " r ON t.room = r.room" ~
                " WHERE t.username = ?);"
            );
            string[1] parameters = [username];
            query(sql, parameters);
        }

        if (changes() == 0)
            return false;

        if (log_db) writeln(
            "[DB] Removed user ", blue, username, norm, "'s tickers"
        );
        return true;
    }

    bool del_excessive_tickers(string room_name)
    {
        if (num_room_tickers(room_name) <= max_room_tickers)
            return false;

        enum sql = (
            "DELETE FROM " ~ tickers_table ~ " WHERE rowid IN (" ~
            " SELECT rowid FROM " ~ tickers_table ~
            " WHERE room = ?" ~
            " ORDER BY rowid DESC" ~
            " LIMIT -1 OFFSET ?" ~
            ");"
        );
        string[2] parameters = [room_name, max_room_tickers.text];
        query(sql, parameters);

        const num_deleted = changes();
        if (num_deleted == 0)
            return false;

        if (log_db) writeln(
            "[DB] Removed ", num_deleted.text, " excessive tickers from room ",
            blue, room_name, norm
        );
        return true;
    }

    RoomTicker[] room_tickers(string room_name)
    {
        enum sql = (
            "SELECT username, content FROM " ~ tickers_table ~
            " WHERE room = ?;"
        );
        string[1] parameters = [room_name];

        Appender!(RoomTicker[]) tickers;
        foreach (ref record; query(sql, parameters)) {
            const username = record[0], content = record[1];
            tickers ~= RoomTicker(room_name, username, content);
        }
        return tickers[];
    }

    RoomTicker[] user_tickers(RoomType type)(string username)
    {
        string[][] res;

        if (type != RoomType.any) {
            enum sql = (
                "SELECT t.room, t.content FROM " ~ tickers_table ~ " t" ~
                " JOIN " ~ rooms_table ~ " r ON t.room = r.room" ~
                " WHERE t.username = ? AND r.type = ?;"
            );
            string[2] parameters = [username, (cast(int) type).text];
            res = query(sql, parameters);
        }
        else {
            enum sql = (
                "SELECT t.room, t.content FROM " ~ tickers_table ~ " t" ~
                " JOIN " ~ rooms_table ~ " r ON t.room = r.room" ~
                " WHERE t.username = ?;"
            );
            string[1] parameters = [username];
            res = query(sql, parameters);
        }

        Appender!(RoomTicker[]) tickers;
        foreach (ref record; res) {
            const room_name = record[0], content = record[1];
            tickers ~= RoomTicker(room_name, username, content);
        }
        return tickers[];
    }

    ulong num_room_tickers(string room_name)
    {
        enum sql = (
            "SELECT COUNT(1) FROM " ~ tickers_table ~ " WHERE room = ?;"
        );
        string[1] parameters = [room_name];
        const res = query(sql, parameters);
        return res.length > 0 ? res[0][0].to!ulong : 0;
    }


    // SQLite

    private void raise_sql_error(string query = null,
                                 string[] parameters = null,
                                 int res = 0)
    {
        const error_code = extended_error_code;
        const error_string = error_string(error_code);

        if (query !is null) {
            writeln("DB: Query [", query, "]");
            writeln("DB: Parameters [", parameters.join(", "), "]");
            writeln("DB: Result code ", res, ".\n\n", error_msg, "\n");
        }

        throw new DatabaseException(
            text("SQLite error ", error_code, " (", error_string, ")")
        );
    }

    private string[][] query(string query, string[] parameters = null)
    {
        Appender!(string[][]) ret;
        sqlite3_stmt* stmt;

        auto res = prepare(query, stmt);
        if (res != SQLITE_OK) {
            raise_sql_error(query, parameters, res);
            return ret[];
        }

        foreach (i, ref parameter; parameters) {
            const index = cast(int) i + 1;
            if (parameter !is null)
                res = bind_text(stmt, index, parameter);
            else
                res = bind_null(stmt, index);

            if (res != SQLITE_OK) {
                finalize(stmt);
                raise_sql_error(query, parameters, res);
                return ret[];
            }
        }

        res = step(stmt);
        while (res == SQLITE_ROW) {
            Appender!(string[]) record;
            foreach (i; 0 .. column_count(stmt))
                record ~= column_text(stmt, i);

            ret ~= record[];
            res = step(stmt);
        }

        finalize(stmt);

        if (res != SQLITE_DONE)
            raise_sql_error(query, parameters, res);

        return ret[];
    }

    @trusted
    string sqlite_version()
    {
        return sqlite3_libversion.fromStringz;
    }

    @trusted
    private void initialize()
    {
        if (sqlite3_initialize() != SQLITE_OK)
            raise_sql_error();
    }

    @trusted
    private void shutdown() scope
    {
        if (sqlite3_shutdown() != SQLITE_OK)
            raise_sql_error();
    }

    @trusted
    private void config(int option)
    {
        if (sqlite3_config(option) != SQLITE_OK)
            raise_sql_error();
    }

    @trusted
    private void db_config(int option, int value)
    {
        if (sqlite3_db_config(db, option, value, null) != SQLITE_OK)
            // Ignore response, since SQLite versions shipped with older
            // Windows and macOS versions may lack newer options. Other
            // operations will proceed as usual.
            return;
    }

    @trusted
    private int changes()
    {
        return sqlite3_changes(db);
    }

    @trusted
    private void open(string filename)
    {
        if (sqlite3_open(filename.toStringz, &db) != SQLITE_OK)
            raise_sql_error();
    }

    @trusted
    private void close() scope
    {
        if (sqlite3_close(db) != SQLITE_OK)
            raise_sql_error();
    }

    @trusted
    private int extended_error_code()
    {
        return sqlite3_extended_errcode(db);
    }

    @trusted
    private string error_msg()
    {
        return sqlite3_errmsg(db).fromStringz.idup;
    }

    @trusted
    private string error_string(int error_code)
    {
        return sqlite3_errstr(error_code).fromStringz.idup;
    }

    @trusted
    private int prepare(string query, out sqlite3_stmt* statement)
    {
        return sqlite3_prepare_v2(
            db, query.toStringz, cast(int) query.length, &statement, null
        );
    }

    @trusted
    private static int bind_null(sqlite3_stmt* statement, int index)
    {
        return sqlite3_bind_null(statement, index);
    }

    @trusted
    private static int bind_text(sqlite3_stmt* statement, int index,
                                 string value)
    {
        return sqlite3_bind_text(
            statement, index, value.toStringz, cast(int) value.length, null
        );
    }

    @trusted
    private static int column_count(sqlite3_stmt* statement)
    {
        return sqlite3_column_count(statement);
    }

    @trusted
    private static int step(sqlite3_stmt* statement)
    {
        return sqlite3_step(statement);
    }

    @trusted
    private static string column_text(sqlite3_stmt* statement, int index)
    {
        return sqlite3_column_text(statement, index).fromStringz.idup;
    }

    @trusted
    private void finalize(sqlite3_stmt* statement)
    {
        if (sqlite3_finalize(statement) != SQLITE_OK)
            raise_sql_error();
    }
}

// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.defines;
@safe:

import std.datetime : minutes, msecs, seconds;
import std.string : replace;

// Constants

enum VERSION                     = format_version;
enum default_db_filename         = "soulfind.db";
enum default_port                = 2242;
enum default_max_users           = 100000;
enum default_private_mode        = false;
enum default_motd                = "Soulfind %sversion%";
enum login_timeout               = 1.minutes;
enum kick_duration               = 2.minutes;
enum user_check_interval         = 15.seconds;
enum search_dist_interval        = 650.msecs;
enum wish_interval               = 12.minutes;
enum wish_interval_privileged    = 2.minutes;
enum conn_backlog_length         = 512;
enum conn_buffer_size            = 8192;
enum max_in_msg_size             = 8192;
enum max_chat_message_length     = 2048;
enum max_interest_length         = 64;
enum max_room_name_length        = 24;
enum max_room_ticker_length      = 1024;
enum max_search_term_length      = 256;
enum max_username_length         = 30;
enum max_global_recommendations  = 200;
enum max_user_recommendations    = 100;
enum max_user_interests          = 30;
enum max_room_tickers            = 200;
enum speed_weight                = 0.2;
enum pbkdf2_iterations           = 100000;
enum server_username             = "server";
enum exit_message                = "A la prochaine...";


// Types

enum RoomType : int
{
    any           = -2,
    non_existent  = -1,
    _public       = 0,
    _private      = 1
}

enum RoomMemberType : int
{
    any           = -2,
    non_existent  = -1,
    normal        = 0,
    operator      = 1
}

enum SearchFilterType : uint
{
    server  = 0,
    client  = 1
}


// Structs

struct RoomTicker
{
    string  room_name;
    string  username;
    string  content;
}

struct UserStats
{
    bool  exists;
    uint  upload_speed;
    uint  num_files;
    uint  num_folders;

    bool  updating_speed;
    bool  updating_shared;
}


// Terminal Colors

enum norm                        = "\033[0m";        // reset to normal
enum bold                        = "\033[1m";        // bold intensity
enum dim                         = "\033[2m";        // dim intensity
enum blue                        = "\033[01;94m";    // foreground blue
enum red                         = "\033[01;91m";    // foreground red


// Logging

enum Log : uint
{
    disabled  = 0,
    all       = 1,
    redacted  = 2
}

bool        log_conn;
bool        log_db;
bool        log_msg_in;
bool        log_msg_out;
bool        log_msg_rx;
bool        log_msg_tx;
bool[int]   log_msg_codes;


// Version (YYYY-MM-DD)

private string format_version() {
    enum date = __DATE__.replace(" ", "0");
    enum year = date[7 .. $];
    static immutable months = [
        "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04", "May": "05",
        "Jun": "06", "Jul": "07", "Aug": "08", "Sep": "09", "Oct": "10",
        "Nov": "11", "Dec": "12"
    ];
    enum month = months[date[0 .. 3]];
    enum day = date[4 .. 6];
    return year ~ "-" ~ month ~ "-" ~ day;
}

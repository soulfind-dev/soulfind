// SPDX-FileCopyrightText: 2026 Soulfind Contributors
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server.log;
@safe:

import soulfind.defines : log_db;
import std.conv : ConvException, to;
import std.stdio : writeln;
import std.string : join;

enum Log : uint
{
    disabled  = 0,
    all       = 1,
    redacted  = 2
}

bool        log_conn;
bool        log_msg_in;
bool        log_msg_out;
bool        log_msg_rx;
bool        log_msg_tx;
bool[int]   log_msg_codes;

static all_log_categories = ["conn", "db", "msg", "r", "rx", "t", "tx"];

void enable_log_categories(string[] log_categories)
{
    foreach (category; log_categories) {
        switch (category) {
        case "conn":
            log_conn = true;
            break;

        case "db":
            log_db = true;
            break;

        case "msg":
            log_msg_in = log_msg_out = true;
            break;

        case "r":
            log_msg_in = true;
            break;

        case "rx":
            log_msg_in = log_msg_rx = true;
            break;

        case "t":
            log_msg_out = true;
            break;

        case "tx":
            log_msg_out = log_msg_tx = true;
            break;

        default:
            try {
                uint msg_code = category.to!uint;
                log_msg_codes[msg_code] = true;
                break;
            }
            catch (ConvException) {}

            writeln(
                "Available log categories: '", all_log_categories.join("' '"),
                "' '", uint.min, "'..'", uint.max, "'"
            );
            throw new Exception("Unknown log category '" ~ category ~ "'");
        }
    }

    if (log_msg_codes.length > 0 && !log_msg_in && !log_msg_out)
        log_msg_in = log_msg_out = true;

    if (log_msg_codes.length == 0 && (log_msg_in || log_msg_out)) {
        foreach (code; 1 .. 161) log_msg_codes[code] = true;
        foreach (code; 1001 .. 1004) log_msg_codes[code] = true;
        writeln("[MSG] Logging all ", log_msg_codes.length, " codes",
                " (no message code number filters were specified)");
    }
}

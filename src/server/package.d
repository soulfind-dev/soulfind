// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server;
@safe:

import soulfind.cli : CommandOption, parse_args, print_help, print_version,
                      setup_console;
import soulfind.defines : default_db_filename, exit_message;
import soulfind.server.conns : increase_fd_limit;
import soulfind.server.log : enable_log_categories;
import soulfind.server.server : Server;
import soulfind.signal : setup_signal_handler;
import std.conv : to;
import std.stdio : writeln;

int main(string[] args)
{
    string  db_filename = default_db_filename;
    ushort  port;
    bool    show_version;
    bool    show_help;

    auto options = [
        CommandOption(
            "d", "database", (
                "Database path (default: " ~ default_db_filename ~ ")."
            ),
            (values) { db_filename = values[0]; },
            "path"
        ),
        CommandOption(
            "p", "port", "Listening port.",
            (values) { port = values[0].to!ushort; },
            "port"
        ),
        CommandOption(
            "l", "log", "Additional logging.",
            (values) { enable_log_categories(values); },
            "categories", ["conn", "db", "msg"]
        ),
        CommandOption(
            "v", "version", "Show version.",
            (_) { show_version = true; }
        ),
        CommandOption(
            "h", "help", "Show this help message.",
            (_) { show_help = true; }
        )
    ];

    setup_console();

    try {
        parse_args(args, options);
    }
    catch (Exception e) {
        writeln(e.msg);
        return 2;
    }

    if (show_version) {
        print_version();
        return 0;
    }

    if (show_help) {
        print_help("Soulseek server implementation in D", options);
        return 0;
    }

    setup_signal_handler();
    increase_fd_limit();

    auto server = new Server(db_filename);
    const success = server.listen(port);
    const exit_code = success ? 0 : 1;

    if (exit_code == 0) writeln("\n", exit_message);
    return exit_code;
}

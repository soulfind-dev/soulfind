// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server;
@safe:

import soulfind.cli : CommandOption, parse_args, print_help, print_version,
                      setup_console;
import soulfind.defines : default_db_filename, exit_message;
import soulfind.log : Category, enable, enable_msg_code, log, logged,
                      UnknownCategoryException;
import soulfind.server.conns : increase_fd_limit;
import soulfind.server.server : Server;
import soulfind.signal : setup_signal_handler;
import std.conv : ConvException, text, to;
import std.stdio : writeln;
import std.string : join;

private void enable_logging(string[] log_categories)
{
    bool enabled_code;

    foreach (category; log_categories) {
        switch (category) {
        case Category.conn:
        case Category.db:
        case Category.msg:
        case Category.r:
        case Category.rx:
        case Category.t:
        case Category.tx:
            (cast(Category) category).enable();
            break;

        default:
            try {
                const msg_code = category.to!uint;
                enable_msg_code(msg_code);
                enabled_code = true;
                break;
            }
            catch (ConvException) {}

            string[] all_categories = [
                Category.conn, Category.db, Category.msg,
                Category.r, Category.rx, Category.t, Category.tx
            ];
            writeln(
                "Available log categories: '",
                all_categories.join("' '"), "' '1'..'1003'"
            );
            throw new UnknownCategoryException(
                "Unknown log category '" ~ category ~ "'"
            );
        }
    }

    if (enabled_code) {
        if (!Category.msg.logged) Category.msg.enable();
        return;
    }
    log!(Category.msg)(
        "Logging all message codes (no number filters were specified)"
    );
}

int main(string[] args)
{
    string  db_filename = default_db_filename;
    ushort  port;
    bool    show_version;
    bool    show_help;

    auto options = [
        CommandOption(
            "d", "database", text(
                "Database path (default: ", default_db_filename, ")."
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
            (categories) { enable_logging(categories); },
            "categories", [
                Category.conn, Category.db, Category.msg
            ]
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

    setup_signal_handler();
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

    increase_fd_limit();

    auto server = new Server(db_filename);
    const success = server.listen(port);
    const exit_code = success ? 0 : 1;

    log("\n", exit_message);
    return exit_code;
}

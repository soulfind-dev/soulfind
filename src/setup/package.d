// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.setup;
@safe:

import soulfind.cli : CommandOption, parse_args, print_help, print_version,
                      setup_console;
import soulfind.defines : default_db_filename, exit_message;
import soulfind.log : Category, enable, log, UnknownCategoryException;
import soulfind.setup.setup : Setup;
import soulfind.signal : setup_signal_handler;
import std.conv : text;
import std.stdio : writeln;
import std.string : join;

private void enable_logging(string[] log_categories)
{
    foreach (category; log_categories)
        switch (category) {
        case Category.db:
            (cast(Category) category).enable();
            break;

        default:
            string[] all_categories = [ Category.db ];
            writeln(
                "Available log categories: '", all_categories.join("' '"), "'"
            );
            throw new UnknownCategoryException(
                "Unknown log category '" ~ category ~ "'"
            );
        }
}

int main(string[] args)
{
    string  db_filename = default_db_filename;
    string  db_backup_filename;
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
            "b", "backup", text(
                "Back up database to file path."
            ),
            (values) { db_backup_filename = values[0]; },
            "path"
        ),
        CommandOption(
            "l", "log", "Additional logging.",
            (categories) { enable_logging(categories); },
            "categories", [ Category.db ]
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
        print_help("Soulfind server management tool", options);
        return 0;
    }

    int exit_code;
    auto setup = new Setup(db_filename);

    if (db_backup_filename !is null) {
        const success = setup.backup_db(db_backup_filename);
        exit_code = success ? 0 : 1;
        return exit_code;
    }

    setup.show();

    log("\n", exit_message);
    return exit_code;
}

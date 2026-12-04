// SPDX-FileCopyrightText: 2026 Soulfind Contributors
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.setup.log;
@safe:

import soulfind.defines : log_db;
import std.stdio : writeln;
import std.string : join;

static all_log_categories = ["db"];

void enable_log_categories(string[] log_categories)
{
    foreach (category; log_categories)
        switch (category) {
        case "db":
            log_db = true;
            break;

        default:
            writeln(
                "Available log categories: '", all_log_categories.join("' '"),
                "'"
            );
            throw new Exception("Unknown log category '" ~ category ~ "'");
        }
}

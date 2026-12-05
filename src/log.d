// SPDX-FileCopyrightText: 2026 Soulfind Contributors
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.log;
@safe:

import std.stdio : writeln;

enum Log : uint
{
    disabled  = 0,
    all       = 1,
    redacted  = 2
}

enum Category : string
{
    none  = "none",
    conn  = "conn",
    db    = "db",
    msg   = "msg",
    r     = "r",
    rx    = "rx",
    t     = "t",
    tx    = "tx"
}

final class UnknownCategoryException : Exception
{
    this(string msg, string file = __FILE__, size_t line = __LINE__) {
        super(msg, file, line);
    }
}

private bool[Category]  enabled_categories;
private bool[uint]      enabled_msg_codes;

private string get_message_prefix(Category category)
{
    switch (category) {
    case Category.conn:
        return "CONN";

    case Category.db:
        return "DB";

    case Category.msg:
    case Category.r:
    case Category.t:
        return "MSG";

    default:
        return null;
    }
}

void enable(Category category)
{
    switch (category) {
    case Category.msg:
        enabled_categories[Category.r] = true;
        enabled_categories[Category.t] = true;
        break;

    case Category.r:
    case Category.t:
        enabled_categories[Category.msg] = true;
        break;

    case Category.rx:
        enabled_categories[Category.msg] = true;
        enabled_categories[Category.r] = true;
        break;

    case Category.tx:
        enabled_categories[Category.msg] = true;
        enabled_categories[Category.t] = true;
        break;

    default:
        break;
    }
    enabled_categories[category] = true;
}

void enable_msg_code(uint code)
{
    enabled_msg_codes[code] = true;
}

bool logged(Category category)
{
    if (category == Category.none)
        return true;

    return (category in enabled_categories) !is null;
}

bool msg_logged(uint code)
{
    if (enabled_msg_codes.length > 0)
        return (code in enabled_msg_codes) !is null;

    if (Category.msg.logged)
        return true;

    return false;
}

void log(Category category = Category.none, T...)(T args)
{
    if (!category.logged)
        return;

    const prefix = get_message_prefix(category);
    if (prefix.length > 0) {
        writeln("[", prefix, "] ", args);
        return;
    }
    writeln(args);
}

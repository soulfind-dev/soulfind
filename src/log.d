// SPDX-FileCopyrightText: 2026 Soulfind Contributors
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.log;
@safe:

import std.bitmanip : BitArray;
import std.stdio : writeln;

enum Log
{
    disabled,
    all,
    redacted
}

enum Category
{
    none  = 1 << 0,
    conn  = 1 << 1,
    db    = 1 << 2,
    msg   = 1 << 3,
    r     = 1 << 4,
    rx    = 1 << 5,
    t     = 1 << 6,
    tx    = 1 << 7
}

final class UnknownCategoryException : Exception
{
    this(string msg, string file = __FILE__, size_t line = __LINE__) {
        super(msg, file, line);
    }
}

private uint              enabled_categories;
private bool[ushort.max]  enabled_msgs;
private bool              has_enabled_msg;

Category category(string name)
{
    switch (name) {
    case "conn":
        return Category.conn;

    case "db":
        return Category.db;

    case "msg":
        return Category.msg;

    case "r":
        return Category.r;

    case "rx":
        return Category.rx;

    case "t":
        return Category.t;

    case "tx":
        return Category.tx;

    default:
        return Category.none;
    }
}

private string prefix(Category category)
{
    switch (category) {
    case Category.conn:
        return "CONN";

    case Category.db:
        return "DB";

    case Category.msg, Category.r, Category.t:
        return "MSG";

    default:
        return null;
    }
}

void enable(Category category)
{
    switch (category) {
    case Category.msg:
        enabled_categories |= Category.r;
        enabled_categories |= Category.t;
        break;

    case Category.r, Category.t:
        enabled_categories |= Category.msg;
        break;

    case Category.rx:
        enabled_categories |= Category.msg;
        enabled_categories |= Category.r;
        break;

    case Category.tx:
        enabled_categories |= Category.msg;
        enabled_categories |= Category.t;
        break;

    default:
        break;
    }
    enabled_categories |= category;
}

void enable(ushort msg_code)
{
    if (msg_code == 0)
        return;

    enabled_msgs[msg_code - 1] = true;
    has_enabled_msg = true;
}

bool logged(Category category)
{
    if (category == Category.none)
        return true;

    return (enabled_categories & category) != 0;
}

bool logged(uint msg_code)
{
    if (msg_code == 0 || msg_code >= ushort.max)
        return false;

    if (has_enabled_msg)
        return enabled_msgs[msg_code - 1];

    if (Category.msg.logged)
        return true;

    return false;
}

void log(Category category = Category.none, T...)(T args)
{
    if (!category.logged)
        return;

    const prefix = category.prefix;
    if (prefix.length > 0) {
        writeln("[", prefix, "] ", args);
        return;
    }
    writeln(args);
}

// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server.room;
@safe:

import soulfind.db : Database;
import soulfind.defines : blue, dim, Log, log_msg_codes, log_msg_out,
                          log_msg_tx, max_chat_message_length,
                          max_room_ticker_length, norm, RoomMemberType,
                          RoomTicker, RoomType;
import soulfind.server.messages;
import soulfind.server.user : User;
import std.datetime.systime : Clock, SysTime;
import std.stdio : writeln;

final class Room
{
    const string            name;
    const RoomType          type;

    private Database        db;
    private GlobalRoom      global_room;
    private User[string]    users;


    this(string name, RoomType type, Database db, GlobalRoom global_room)
    {
        this.name = name;
        this.type = type < 0 ? RoomType._public : type;
        this.db = db;
        this.global_room = global_room;
    }

    void disband()
    {
        foreach (ref user; users) user.leave_room(name);
    }


    // Users

    void add_user(User user)
    {
        if (user.username in users)
            return;

        users[user.username] = user;

        scope joined_room_msg = new SUserJoinedRoom(
            name, user.username, user.status, user.upload_speed,
            user.upload_slots_full, user.num_files, user.num_folders
        );
        scope join_room_msg = new SJoinRoom(
            name, users,
            db.get_room_owner(name),
            db.room_members!(RoomMemberType.operator)(name)
        );
        scope tickers_msg = new SRoomTickers(name, tickers);

        send_to_all(joined_room_msg);
        user.send_message(join_room_msg);
        user.send_message(tickers_msg);
    }

    void remove_user(string username)
    {
        if (username !in users)
            return;

        auto user = users[username];
        users.remove(username);

        scope left_room_msg = new SUserLeftRoom(name, username);
        scope leave_room_msg = new SLeaveRoom(name);

        send_to_all(left_room_msg);
        user.send_message(leave_room_msg);
    }

    bool is_joined(string username)
    {
        return (username in users) ? true : false;
    }

    bool can_access(string username)
    {
        return type == RoomType._public
            || is_joined(username)
            || db.can_access_room(name, username);
    }

    size_t num_users()
    {
        return users.length;
    }

    void send_to_all(Log log = Log.all)(scope SMessage msg,
                                        bool[string] excluded_users = null)
    {
        if (log != Log.disabled && log_msg_out && msg.code in log_msg_codes) {
            writeln(
                "[MSG] Transmit => ", blue, msg.name, norm, " (code ",
                msg.code, ") to members in room ", blue, name, norm, "..."
            );
            if (log != Log.redacted && log_msg_tx)
                writeln(dim, msg.hexadecimal, norm);
        }

        foreach (ref user; users)
            if (user.username !in excluded_users)
                user.send_message!(Log.disabled)(msg);
    }


    // Chat

    void say(string username, string message)
    {
        if (username !in users)
            return;

        if (message.length > max_chat_message_length)
            return;

        foreach (ref c; message) if (c == '\n' || c == '\r')
            return;

        scope msg = new SSayChatroom(name, username, message);
        send_to_all!(Log.redacted)(msg);
        global_room.say(name, username, message);
    }


    // Tickers

    void add_ticker(string username, string content)
    {
        if (username !in users)
            return;

        if (content.length > max_room_ticker_length)
            return;

        if (content.length == 0) {
            del_ticker(username);
            return;
        }

        if (!db.add_ticker(name, username, content))
            return;

        enum permanent = false;
        del_ticker(username, permanent);

        scope msg = new SRoomTickerAdded(name, username, content);
        send_to_all(msg);

        db.del_excessive_tickers(name);
    }

    void del_ticker(string username, bool permanent = true)
    {
        if (permanent && !db.del_ticker(name, username))
            return;

        scope msg = new SRoomTickerRemoved(name, username);
        send_to_all(msg);
    }

    private RoomTicker[] tickers()
    {
        return db.room_tickers(name);
    }
}

final class GlobalRoom
{
    private User[string] users;


    void add_user(User user)
    {
        if (user.username !in users)
            users[user.username] = user;
    }

    void remove_user(string username)
    {
        users.remove(username);
    }

    bool is_joined(string username)
    {
        return (username in users) ? true : false;
    }

    void send_to_all(Log log = Log.all)(scope SMessage msg)
    {
        if (users.length == 0)
            return;

        if (log != Log.disabled && log_msg_out && msg.code in log_msg_codes) {
            writeln(
                "[MSG] Transmit => ", blue, msg.name, norm, " (code ",
                msg.code, ") to all ", users.length, " global room users..."
            );
            if (log != Log.redacted && log_msg_tx)
                writeln(dim, msg.hexadecimal, norm);
        }
        foreach (ref user; users) user.send_message!(Log.disabled)(msg);
    }

    void say(string room_name, string username, string message)
    {
        scope msg = new SGlobalRoomMessage(room_name, username, message);
        send_to_all!(Log.redacted)(msg);
    }
}

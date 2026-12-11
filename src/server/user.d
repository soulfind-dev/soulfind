// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server.user;
@safe:

import soulfind.defines : blue, bold, login_timeout, max_interest_length,
                          max_room_name_length, max_user_interests,
                          max_username_length, norm, pbkdf2_iterations, red,
                          RoomType, server_username, speed_weight,
                          user_check_interval, UserStats, VERSION,
                          wish_interval, wish_interval_privileged;
import soulfind.pwhash : cancel_password_task, create_salt,
                         hash_password_async, verify_password_async;
import soulfind.server.conns : UserConnection;
import soulfind.server.log : Log;
import soulfind.server.messages;
import soulfind.server.room : Room;
import soulfind.server.server : Server;
import std.array : Appender;
import std.ascii : isPrintable;
import std.conv : text;
import std.datetime : Clock, Duration, MonoTime, seconds, SysTime;
import std.digest : digest, LetterCase, toHexString;
import std.digest.md : MD5;
import std.random : uniform;
import std.socket : InternetAddress;
import std.stdio : writeln;
import std.string : replace, toLower;

final class User
{
    string                  username;
    ClientVersion           client_version;
    InternetAddress         address;
    ObfuscationType         obfuscation_type;
    ushort                  obfuscated_port;

    UserStatus              status;
    bool                    hashing_password;
    bool                    authenticated;

    uint                    upload_speed;       // in B/s
    uint                    upload_slots_full;  // unused in clients
    uint                    num_files;
    uint                    num_folders;
    SysTime                 privileged_until;
    bool                    room_invitations_enabled;

    private Server          server;
    private UserConnection  conn;
    private LoginRejection  login_rejection;
    private MonoTime        last_state_refresh;
    private bool            disconnecting;

    private bool[string]    liked;
    private bool[string]    hated;
    private Room[string]    joined_rooms;
    private bool[string]    watched_users;


    this(Server server, UserConnection conn)
    {
        this.server   = server;
        this.conn     = conn;
        this.address  = new InternetAddress(conn.address.addr,
                                            InternetAddress.PORT_ANY);
    }


    // Login

    string motd()
    {
        return server.db.server_motd
            .replace("%sversion%", VERSION)
            .replace("%users%", server.num_connected_users.text)
            .replace("%username%", username)
            .replace("%version%", client_version.toString);
    }

    bool login_timed_out(MonoTime current_time)
    {
        if (authenticated)
            return false;

        // Login attempts always time out for banned users. Add jitter to
        // login timeout to spread out reconnect attempts after e.g. kicking
        // all online users, which also bans them for a few minutes.
        const login_timeout = login_timeout + uniform(0, 15).seconds;
        return (current_time - conn.created_monotime) >= login_timeout;
    }

    bool should_update_login_status()
    {
        return (
            !disconnecting && authenticated && status == UserStatus.offline
        );
    }

    void authenticate(string username, string password, uint major_version,
                      uint minor_version)
    {
        if (hashing_password) {
            if (username != this.username) {
                // Reattempt by client misuse
                disconnect();
                return;
            }
            cancel_password_task(&password_hashed);
            cancel_password_task(&password_verified);
        }

        this.username = username;
        client_version = ClientVersion(major_version, minor_version);

        if (client_version.major == 0 || client_version.minor == 0) {
            reject_login(LoginRejectionReason.INVALIDVERSION);
            return;
        }

        const invalid_name_reason = check_username(username);
        if (invalid_name_reason !is null) {
            reject_login(
                LoginRejectionReason.INVALIDUSERNAME,
                invalid_name_reason
            );
            return;
        }

        if (password.length == 0) {
            reject_login(LoginRejectionReason.EMPTYPASSWORD);
            return;
        }

        const banned_until = server.db.user_banned_until(username);
        if (banned_until > Clock.currTime)
            // The official server doesn't send a response when a user
            // is banned. We also ban users temporarily when kicking
            // them, and simply closing the connection after some time
            // allows the client to automatically reconnect to the
            // server.
            return;

        if (banned_until > SysTime.init) server.db.unban_user(username);

        if (server.num_connected_users >= server.db.server_max_users) {
            reject_login(LoginRejectionReason.SVRFULL);
            return;
        }

        if (!server.db.user_exists(username)) {
            hash_password(password);
            return;
        }

        hashing_password = true;
        const stored_hash = server.db.user_password_hash(username);
        verify_password_async(stored_hash, password, &password_verified);
    }

    void hash_password(string password, bool is_upgrade = false)
    {
        if (hashing_password) {
            // Reattempt by client misuse
            cancel_password_task(&password_hashed);
            cancel_password_task(&password_upgraded);
        }

        hashing_password = true;
        const hash_callback = is_upgrade ? &password_upgraded
                                         : &password_hashed;
        const salt = create_salt();
        hash_password_async(password, salt, pbkdf2_iterations, hash_callback);
    }

    void password_hashed(string password, string hash)
    {
        hashing_password = false;

        if (authenticated) {
            enum notify_user = true;
            change_password(password, hash, notify_user);
            return;
        }

        if (server.db.server_private_mode) {
            reject_login(LoginRejectionReason.SVRPRIVATE);
            return;
        }

        if (!server.db.add_user(username, hash)) {
            // User was added externally while registering, reauthenticate
            authenticate(
                username, password, client_version.major, client_version.minor
            );
            return;
        }

        finish_login(password);
    }

    void password_upgraded(string password, string hash)
    {
        hashing_password = false;
        change_password(password, hash);
    }

    void password_verified(string password, bool matches, uint iterations)
    {
        hashing_password = false;

        if (!matches) {
            if (server.db.server_private_mode)
                reject_login(LoginRejectionReason.SVRPRIVATE);
            else
                reject_login(LoginRejectionReason.INVALIDPASS);
            return;
        }

        finish_login(password);

        // Upgrade password strength
        if (iterations < pbkdf2_iterations) {
            const is_upgrade = true;
            hash_password(password, is_upgrade);
        }
    }

    void disconnect(bool relogged = false)
    {
        if (!disconnecting) {
            cancel_password_task(&password_hashed);
            cancel_password_task(&password_upgraded);
            cancel_password_task(&password_verified);

            unwatch(username);
            server.del_user(username);

            if (!authenticated) {
                if (login_rejection.reason) writeln(
                    "User ", red, username, norm, " denied (", red,
                    login_rejection.reason, norm, ")"
                );
            }
            else {
                foreach (ref room; joined_rooms) leave_room(room.name);
                server.remove_global_room_user(username);

                update_status(UserStatus.offline);
                writeln("User ", red, username, norm, " logged out");
            }
        }
        disconnecting = true;

        if (relogged) {
            scope relogged_msg = new SRelogged();
            send_message(relogged_msg);
            return;
        }

        server.close_connection(conn);
    }

    bool disconnect_deleted()
    {
        if (!authenticated || disconnecting)
            return false;

        if (server.db.user_exists(username))
            return false;

        // If the user was removed from the database, perform
        // server-side removal and disconnection of deleted
        // users. Send a Relogged message first to prevent the
        // user's client from automatically reconnecting and
        // registering again.

        enum include_received = true;
        server.del_user_pms(username, include_received);
        server.del_user_tickers!(RoomType.any)(username);

        enum relogged = true;
        disconnect(relogged);

        return true;
    }

    bool disconnect_banned()
    {
        if (!authenticated)
            return false;

        if (server.db.user_banned_until(username) <= Clock.currTime)
            return false;

        server.del_user_pms(username);
        server.del_user_tickers!(RoomType.any)(username);
        disconnect();
        return true;
    }

    void refresh_state(MonoTime current_time)
    {
        if ((current_time - last_state_refresh) < user_check_interval)
            return;

        last_state_refresh = current_time;

        // Fetch latest user state from the database, in case it's modified
        // using e.g. Soulsetup

        if (disconnect_deleted())
            return;

        if (disconnect_banned())
            return;

        refresh_privileges();
    }

    private static string check_username(string username)
    {
        if (username.length == 0)
            return "Nick empty.";

        if (username.length > max_username_length)
            return "Nick too long.";

        if (username[0] == ' ' || username[$ - 1] == ' ')
            return "No leading and trailing spaces allowed in nick.";

        foreach (ref c; username) if (!c.isPrintable)
            // Only printable ASCII characters allowed
            return "Invalid characters in nick.";

        if (username == server_username)
            // Disallowed, official server returns empty detail
            return "";

        return null;
    }

    private void reject_login(LoginRejectionReason reason,
                              string detail = null)
    {
        login_rejection = LoginRejection(reason, detail);
        scope response_msg = new SLoginRejected(login_rejection);
        send_message(response_msg);
    }

    private void finish_login(string password)
    {
        authenticated = true;
        auto user = server.get_user(username);

        if (user !is null && user.authenticated) {
            writeln(
                "User ", red, username, norm, " already logged in, ",
                "disconnecting"
            );

            enum relogged = true;
            user.disconnect(relogged);
        }

        const user_stats = server.db.user_stats(username);
        upload_speed = user_stats.upload_speed;
        num_files = user_stats.num_files;
        num_folders = user_stats.num_folders;

        refresh_privileges(false);

        writeln(
            server.db.admin_until(username) > Clock.currTime ?
            "Admin " : "User ", blue, username, norm,
            " logged in with client version ", bold, client_version.toString,
            norm
        );

        server.add_user(this);
        watch(username);

        const checksum = toHexString!(LetterCase.lower)(
            cast(ubyte[]) digest!MD5(password)
        );
        scope response_msg = new SLoginAccepted(
            motd, address.addr, checksum, supporter
        );
        scope wish_interval_msg = new SWishlistInterval(
            privileged ? wish_interval_privileged : wish_interval
        );
        scope privileged_users_msg = new SPrivilegedUsers(
            server.db.usernames("privileges", Clock.currTime.toUnixTime)
        );

        send_message!(Log.redacted)(response_msg);
        server.send_room_list(username);
        send_message(wish_interval_msg);
        send_message(privileged_users_msg);
        server.send_search_filters(username);
        server.deliver_queued_pms(username);
    }

    private void change_password(string password, string hash,
                                 bool notify_user = false)
    {
        server.db.update_user_password(username, hash);

        if (!notify_user)
            return;

        scope response_msg = new SChangePassword(password);
        send_message!(Log.redacted)(response_msg);
    }


    // Status

    void update_status(uint new_status)
    {
        if (new_status == status)
            return;

        final switch (new_status) {
        case UserStatus.offline, UserStatus.away, UserStatus.online:
            scope msg = new SGetUserStatus(username, new_status, privileged);
            status = cast(UserStatus) new_status;
            server.send_to_watching(username, msg);
            break;
        }
    }


    // Stats

    void update_upload_speed(uint new_speed)
    {
        if (upload_speed > 0)
            upload_speed = cast(uint) (
                upload_speed * (1.0 - speed_weight) + new_speed * speed_weight
            );
        else
            upload_speed = new_speed;

        scope msg = new SGetUserStats(
            username, upload_speed, num_files, num_folders
        );
        server.send_to_watching(username, msg);

        UserStats stats;
        stats.upload_speed = upload_speed;
        stats.updating_speed = true;

        server.db.user_update_stats(username, stats);
    }

    void update_shared_stats(uint new_files, uint new_folders)
    {
        num_files = new_files;
        num_folders = new_folders;

        UserStats stats;
        stats.num_files = new_files;
        stats.num_folders = new_folders;
        stats.updating_shared = true;

        server.db.user_update_stats(username, stats);
    }


    // Privileges

    void refresh_privileges(bool notify_user = true)
    {
        if (!authenticated)
            return;

        const was_privileged = privileged;
        const previous_privileged_until = privileged_until;
        privileged_until = server.db.user_privileged_until(username);

        if (!notify_user || privileged_until == previous_privileged_until)
            return;

        if (privileged != was_privileged) {
            scope wish_interval_msg = new SWishlistInterval(
                privileged ? wish_interval_privileged : wish_interval
            );
            scope status_msg = new SGetUserStatus(
                username, status, privileged
            );
            send_message(wish_interval_msg);
            server.send_to_watching(username, status_msg);
        }

        scope privileges_msg = new SCheckPrivileges(privileges);
        send_message(privileges_msg);
    }

    bool privileged()
    {
        return privileged_until > Clock.currTime;
    }

    bool supporter()
    {
        return privileged_until > SysTime.init;
    }

    Duration privileges()
    {
        if (privileged)
            return privileged_until - Clock.currTime;

        return 0.seconds;
    }


    // Watchlist

    void watch(string target_username)
    {
        if (target_username != server_username)
            watched_users[target_username] = true;
    }

    void unwatch(string target_username)
    {
        watched_users.remove(target_username);
    }

    bool is_watching(string target_username)
    {
        return (target_username in watched_users) !is null;
    }

    const watched_usernames()
    {
        return watched_users.byKey;
    }

    size_t num_watched_users()
    {
        return watched_users.length;
    }


    // Interests

    void add_liked_item(string item)
    {
        if (liked.length >= max_user_interests)
            return;

        if (item.length == 0 || item.length > max_interest_length)
            return;

        item = item.toLower;
        if (!likes(item)) liked[item] = true;
    }

    void del_liked_item(string item)
    {
        liked.remove(item.toLower);
    }

    void add_hated_item(string item)
    {
        if (hated.length >= max_user_interests)
            return;

        if (item.length == 0 || item.length > max_interest_length)
            return;

        item = item.toLower;
        if (!hates(item)) hated[item] = true;
    }

    void del_hated_item(string item)
    {
        hated.remove(item.toLower);
    }

    bool likes(string item)
    {
        return (item in liked) !is null;
    }

    bool hates(string item)
    {
        return (item in hated) !is null;
    }

    const liked_items()
    {
        return liked.byKey;
    }

    const hated_items()
    {
        return hated.byKey;
    }


    // Rooms

    void join_room(RoomType type)(string room_name)
    {
        string fail_message = check_room_name(room_name);
        if (fail_message !is null) {
            server.send_pm(server_username, username, fail_message);
            return;
        }

        const owner = type == RoomType._private ? username : null;
        auto room = server.add_room(room_name, owner);

        if (!room.can_access(username)) {
            scope response_msg = new SCantCreateRoom(room_name);
            send_message(response_msg);
            server.send_pm(
                server_username, username,
                text(
                    "The room you are trying to enter (", room_name,
                    ") is registered as private."
                )
            );
            return;
        }

        if (room.type == RoomType._public && type == RoomType._private) {
            server.send_pm(
                server_username, username,
                text("Room (", room_name, ") is registered as public.")
            );
        }

        joined_rooms[room_name] = room;
        room.add_user(this);
    }

    bool leave_room(string room_name)
    {
        if (room_name !in joined_rooms)
            return false;

        auto room = joined_rooms[room_name];
        room.remove_user(username);
        joined_rooms.remove(room_name);

        if (room.num_users == 0) {
            const permanent = (room.type == RoomType._public);
            server.del_room(room_name, permanent);
        }
        return true;
    }

    void room_membership_granted(string room_name)
    {
        scope msg = new SRoomMembershipGranted(room_name);
        send_message(msg);
        server.send_room_list(username);
    }

    void room_membership_revoked(string room_name)
    {
        scope msg = new SRoomMembershipRevoked(room_name);
        send_message(msg);
        leave_room(room_name);
        server.send_room_list(username);
    }

    void room_operatorship_granted(string room_name)
    {
        scope msg = new SRoomOperatorshipGranted(room_name);
        send_message(msg);
        server.send_room_list(username);
    }

    void room_operatorship_revoked(string room_name)
    {
        scope msg = new SRoomOperatorshipRevoked(room_name);
        send_message(msg);
        server.send_room_list(username);
    }

    string[] joined_room_names(RoomType type)()
    {
        Appender!(string[]) room_names;
        foreach (ref room; joined_rooms)
            if (type == RoomType.any || room.type == type)
                room_names ~= room.name;
        return room_names[];
    }

    bool joined_same_room(string target_username)
    {
        foreach (ref room; joined_rooms)
            if (room.is_joined(target_username))
                return true;

        return false;
    }

    private static string check_room_name(string room_name)
    {
        if (room_name.length == 0)
            return "Could not create room. Reason: Room name empty.";

        if (room_name.length > max_room_name_length)
            return text(
                "Could not create room. Reason: Room name ", room_name,
                " longer than ", max_room_name_length, " characters."
            );

        if (room_name[0] == ' ' || room_name[$ - 1] == ' ')
            return text(
                "Could not create room. Reason: Room name ", room_name,
                " contains leading or trailing spaces."
            );

        bool found_space;
        foreach (i, ref c; room_name) {
            if (!c.isPrintable) {
                // Only printable ASCII characters allowed
                return text(
                    "Could not create room. Reason: Room name ", room_name,
                    " contains invalid characters."
                );
            }
            if (c != ' ') {
                found_space = false;
                continue;
            }
            if (found_space) {
                return text(
                    "Could not create room. Reason: Room name ", room_name,
                    " contains multiple following spaces."
                );
            }
            found_space = true;
        }
        return null;
    }


    // Connection I/O

    void handle_io_events(bool recv_ready, bool send_ready)
    {
        bool recv_success = true;
        bool send_success = true;

        if (recv_ready)
            recv_success = conn.recv_buffer(this);

        if (send_ready) {
            send_success = conn.send_buffer();
        }
        else if (should_update_login_status) {
            // In order to receive the SetWaitPort message from the
            // user in time, delay the initial status update and
            // broadcast to watching users as much as possible.
            // Otherwise we may end up sending the default dummy
            // listening port to watching users attempting to resume
            // file transfers.
            update_status(UserStatus.online);
        }

        const io_success = recv_success && send_success;
        if (io_success && conn.is_sending)
            // In order to avoid closing connections early before delivering
            // e.g. a Relogged message, wait until the output buffer is sent
            return;

        if (io_success && !disconnecting)
            return;

        disconnect();
    }

    void send_message(Log log = Log.all)(scope SMessage msg)
    {
        conn.send_message!log(msg, username);
    }
}

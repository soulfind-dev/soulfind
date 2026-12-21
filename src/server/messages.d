// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.server.messages;
@safe:

import soulfind.defines : blue, dim, norm, red, RoomTicker;
import soulfind.server.log : Log, log_msg_codes, log_msg_in, log_msg_rx;
import soulfind.server.user : User;
import std.array : Appender;
import std.ascii : hexDigits;
import std.bitmanip : Endian, nativeToLittleEndian, peek;
import std.conv : text;
import std.datetime : days, Duration, SysTime;
import std.digest : LetterCase, toHexString;
import std.socket : InternetAddress;
import std.stdio : writeln;
import std.utf : UTFException, validate;

// Constants

enum LoginRejectionReason : string
{
    none             = null,
    INVALIDUSERNAME  = "INVALIDUSERNAME",
    EMPTYPASSWORD    = "EMPTYPASSWORD",
    INVALIDPASS      = "INVALIDPASS",
    INVALIDVERSION   = "INVALIDVERSION",
    SVRFULL          = "SVRFULL",
    SVRPRIVATE       = "SVRPRIVATE"
}

enum ObfuscationType : uint
{
    none     = 0,
    rotated  = 1
}

enum UserStatus : uint
{
    offline  = 0,
    away     = 1,
    online   = 2
}


// Structs

struct ClientVersion
{
    uint  major;
    uint  minor;

    string toString() const
    {
        return text(major, ".", minor);
    }
}

struct LoginRejection
{
    LoginRejectionReason  reason;
    string                detail;
}

struct RoomStats
{
    string  name;
    uint    num_users;
}

struct Recommendation
{
    string  item;
    int     rating;
}

struct SimilarUser
{
    string  username;
    uint    rating;
}

struct LimitedRecommendations
{
    Recommendation[]  descending_items;
    Recommendation[]  ascending_items;
}

struct RelatedSearchTerm
{
    string  term;
    uint    score;
}


// Message Codes

enum Login                          = 1;
enum SetWaitPort                    = 2;
enum GetPeerAddress                 = 3;
enum WatchUser                      = 5;
enum UnwatchUser                    = 6;
enum GetUserStatus                  = 7;
enum SayChatroom                    = 13;
enum JoinRoom                       = 14;
enum LeaveRoom                      = 15;
enum UserJoinedRoom                 = 16;
enum UserLeftRoom                   = 17;
enum ConnectToPeer                  = 18;
enum MessageUser                    = 22;
enum MessageAcked                   = 23;
enum FileSearch                     = 26;
enum SetStatus                      = 28;
enum ServerPing                     = 32;
enum SendConnectToken               = 33;    // Obsolete
enum SharedFoldersFiles             = 35;
enum GetUserStats                   = 36;
enum UploadSlotsFull                = 40;    // Obsolete
enum Relogged                       = 41;
enum UserSearch                     = 42;
enum SimilarRecommendations         = 50;    // Obsolete
enum AddThingILike                  = 51;
enum RemoveThingILike               = 52;
enum Recommendations                = 54;
enum MyRecommendations              = 55;    // Obsolete
enum GlobalRecommendations          = 56;
enum UserInterests                  = 57;
enum PlaceInLineRequest             = 59;    // Obsolete
enum RoomList                       = 64;
enum AdminMessage                   = 66;
enum GlobalUserList                 = 67;    // Obsolete
enum PrivilegedUsers                = 69;
enum HaveNoParent                   = 71;
enum ParentIP                       = 73;    // Deprecated
enum ParentMinSpeed                 = 83;
enum ParentSpeedRatio               = 84;
enum CheckPrivileges                = 92;
enum EmbeddedMessage                = 93;
enum AcceptChildren                 = 100;
enum PossibleParents                = 102;
enum WishlistSearch                 = 103;
enum WishlistInterval               = 104;
enum SimilarUsers                   = 110;
enum ItemRecommendations            = 111;
enum ItemSimilarUsers               = 112;
enum RoomTickers                    = 113;
enum RoomTickerAdded                = 114;
enum RoomTickerRemoved              = 115;
enum SetRoomTicker                  = 116;
enum AddThingIHate                  = 117;
enum RemoveThingIHate               = 118;
enum RoomSearch                     = 120;
enum SendUploadSpeed                = 121;
enum UserPrivileged                 = 122;   // Obsolete
enum GivePrivileges                 = 123;
enum NotifyPrivileges               = 124;   // Obsolete
enum AckNotifyPrivileges            = 125;   // Obsolete
enum BranchLevel                    = 126;
enum BranchRoot                     = 127;
enum ChildDepth                     = 129;   // Obsolete
enum ResetDistributed               = 130;
enum RoomMembers                    = 133;
enum AddRoomMember                  = 134;
enum RemoveRoomMember               = 135;
enum CancelRoomMembership           = 136;
enum CancelRoomOwnership            = 137;
enum RoomMembershipGranted          = 139;
enum RoomMembershipRevoked          = 140;
enum EnableRoomInvitations          = 141;
enum ChangePassword                 = 142;
enum AddRoomOperator                = 143;
enum RemoveRoomOperator             = 144;
enum RoomOperatorshipGranted        = 145;
enum RoomOperatorshipRevoked        = 146;
enum CancelRoomOperatorship         = 147;
enum RoomOperators                  = 148;
enum MessageUsers                   = 149;
enum JoinGlobalRoom                 = 150;
enum LeaveGlobalRoom                = 151;
enum GlobalRoomMessage              = 152;
enum RelatedSearch                  = 153;   // Obsolete
enum ExcludedSearchPhrases          = 160;
enum CantConnectToPeer              = 1001;
enum CantCreateRoom                 = 1003;

enum DistribSearch                  = 3;

// Incoming Messages

abstract class UMessage
{
    const uint      code;
    bool            is_valid = true;
    private size_t  offset;
    private const immutable(ubyte)[] in_buf;

    this(in immutable(ubyte)[] in_buf, in string in_username = null,
         in Log log = Log.all) scope
    {
        this.in_buf = in_buf;
        code = read!uint();

        if (log == Log.disabled || !log_msg_in || code !in log_msg_codes)
            return;

        writeln(
            "[MSG] Received <- ", blue, this.name, norm, " (code ", code,
            ") <- from user ",
            blue, log != Log.redacted ? in_username : "[ redacted ]", norm
        );
        if (log != Log.redacted && log_msg_rx) writeln(dim, hex, norm);
    }

    private string name() scope
    {
        const cls_name = typeid(this).name;
        foreach_reverse (i; 0 .. cls_name.length)
            if (cls_name[i] == '.')
                return cls_name[i + 1 .. $];
        return cls_name;
    }

    private char[] hex() scope
    {
        // --log rx
        auto output = new char[in_buf[].length * 3];
        foreach (i, ref c; in_buf) {
            auto j = i * 3;
            output[j++] = hexDigits[c >> 4];
            output[j++] = hexDigits[c & 15];
            output[j++] = ' ';
        }
        return output[0 .. $ - 1];
    }

    private bool has_unread_data() scope
    {
        return offset < in_buf.length;
    }

    private T read(T)() scope
        if (is(T == bool) || is(T == int) || is(T == uint) || is(T == string))
    {
        T value;
        if (!is_valid)
            return value;

        uint size;
        static if (is(T == string))
            size = read!uint();
        else
            size = T.sizeof;

        if (offset + size <= in_buf.length) {
            static if (is(T == string)) {
                const bytes = in_buf[offset .. offset + size];
                offset += size;

                try {
                    // Validate UTF-8
                    value = cast(string) bytes;
                    value.validate();
                }
                catch (UTFException) {
                    // Latin-1 fallback
                    auto wchars = new wchar[bytes.length];
                    foreach (i, ref c; bytes) wchars[i] = cast(wchar) c;
                    value = wchars.text;
                }
            }
            else {
                value = in_buf.peek!(T, Endian.littleEndian)(&offset);
            }
        }
        else {
            if (log_msg_in) writeln(
                "[MSG] Message code ", code, ", offset ", offset,
                ", not enough data reading ", T.stringof, " of size ", size
            );
            is_valid = false;
        }
        return value;
    }
}

final class ULogin : UMessage
{
    const string  username;
    const string  password;
    const uint    major_version;
    const string  checksum;        // MD5 checksum of username + password
    const uint    minor_version;

    this(in immutable(ubyte)[] in_buf) scope
    {
        super(in_buf, null, Log.redacted);

        username = read!string();
        password = read!string();

        // Older clients would not send these

        if (!has_unread_data)
            return;

        major_version = read!uint();

        if (!has_unread_data)
            return;

        checksum = read!string();

        if (!has_unread_data)
            return;

        minor_version = read!uint();
    }
}

final class USetWaitPort : UMessage
{
    const uint  port;
    const uint  obfuscation_type;
    const uint  obfuscated_port;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        port = read!uint();

        if (!has_unread_data)
            return;

        // Optional
        obfuscation_type = read!uint();

        if (!has_unread_data)
            return;

        // Optional
        obfuscated_port = read!uint();
    }
}

final class UGetPeerAddress : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UWatchUser : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UUnwatchUser : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UGetUserStatus : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class USayChatroom : UMessage
{
    const string  room_name;
    const string  message;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.redacted);

        room_name = read!string();
        message   = read!string();
    }
}

final class UJoinRoom : UMessage
{
    const string  room_name;
    const uint    room_type;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();

        if (!has_unread_data)
            return;

        // Optional, assume public otherwise
        room_type = read!uint();
    }
}

final class ULeaveRoom : UMessage
{
    const string room_name;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
    }
}

final class UConnectToPeer : UMessage
{
    const uint    token;
    const string  username;
    const string  conn_type;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        token     = read!uint();
        username  = read!string();
        conn_type = read!string();
    }
}

final class UMessageUser : UMessage
{
    const string  username;
    const string  message;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.redacted);

        username = read!string();
        message  = read!string();
    }
}

final class UMessageAcked : UMessage
{
    const uint message_id;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.redacted);

        message_id = read!uint();
    }
}

final class UFileSearch : UMessage
{
    const uint    token;
    const string  search_term;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        token = read!uint();
        search_term = read!string();
    }
}

final class UWishlistSearch : UMessage
{
    const uint    token;
    const string  search_term;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        token = read!uint();
        search_term = read!string();
    }
}

final class USimilarUsers : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class USetStatus : UMessage
{
    const uint status;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        status = read!uint();
    }
}

final class UServerPing : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class USendConnectToken : UMessage
{
    const string  username;
    const uint    token;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
        token    = read!uint();
    }
}

final class USendUploadSpeed : UMessage
{
    const uint speed;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        speed = read!uint();
    }
}

final class USharedFoldersFiles : UMessage
{
    const uint  num_folders;
    const uint  num_files;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        num_folders = read!uint();
        num_files   = read!uint();
    }
}

final class UGetUserStats : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UUploadSlotsFull : UMessage
{
    const uint slots_full;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        slots_full = read!uint();
    }
}

final class UUserSearch : UMessage
{
    const string  username;
    const uint    token;
    const string  search_term;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username    = read!string();
        token       = read!uint();
        search_term = read!string();
    }
}

final class USimilarRecommendations : UMessage
{
    const string recommendation;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        recommendation = read!string();
    }
}

final class UAddThingILike : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class URemoveThingILike : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class URecommendations : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UMyRecommendations : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UGlobalRecommendations : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UUserInterests : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UPlaceInLineRequest : UMessage
{
    const string  username;
    const uint    token;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
        token    = read!uint();
    }
}

final class URoomList : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UGlobalUserList : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UHaveNoParent : UMessage
{
    const bool no_parent;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        no_parent = read!bool();
    }
}

final class UParentIP : UMessage
{
    const uint ip_address;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        ip_address = read!uint();
    }
}

final class UCheckPrivileges : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class UAcceptChildren : UMessage
{
    const bool accept;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        accept = read!bool();
    }
}

final class UAddThingIHate : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class URemoveThingIHate : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class UItemRecommendations : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class UItemSimilarUsers : UMessage
{
    const string item;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        item = read!string();
    }
}

final class USetRoomTicker : UMessage
{
    const string  room_name;
    const string  content;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
        content   = read!string();
    }
}

final class URoomSearch : UMessage
{
    const string  room_name;
    const uint    token;
    const string  search_term;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name   = read!string();
        token       = read!uint();
        search_term = read!string();
    }
}

final class UUserPrivileged : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UGivePrivileges : UMessage
{
    const string    username;
    const Duration  duration;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
        duration = read!uint().days;
    }
}

final class UNotifyPrivileges : UMessage
{
    const uint    token;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        token = read!uint();
        username = read!string();
    }
}

final class UBranchLevel : UMessage
{
    const uint level;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        level = read!int();
    }
}

final class UBranchRoot : UMessage
{
    const string username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        username = read!string();
    }
}

final class UChildDepth : UMessage
{
    const uint depth;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        depth = read!uint();
    }
}

final class UAddRoomMember : UMessage
{
    const string  room_name;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
        username = read!string();
    }
}

final class URemoveRoomMember : UMessage
{
    const string  room_name;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
        username = read!string();
    }
}

final class UCancelRoomMembership : UMessage
{
    const string room_name;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
    }
}

final class UCancelRoomOwnership : UMessage
{
    const string room_name;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
    }
}

final class UEnableRoomInvitations : UMessage
{
    const bool enable;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        enable = read!bool();
    }
}

final class UChangePassword : UMessage
{
    const string password;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.redacted);

        password = read!string();
    }
}

final class UAddRoomOperator : UMessage
{
    const string  room_name;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
        username = read!string();
    }
}

final class URemoveRoomOperator : UMessage
{
    const string  room_name;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
        username = read!string();
    }
}

final class UCancelRoomOperatorship : UMessage
{
    const string room_name;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        room_name = read!string();
    }
}

final class UMessageUsers : UMessage
{
    const(string)[]  usernames;
    const string     message;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.redacted);

        foreach (i; 0 .. read!uint()) usernames ~= read!string();
        message = read!string();
    }
}

final class UJoinGlobalRoom : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class ULeaveGlobalRoom : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);
    }
}

final class URelatedSearch : UMessage
{
    const string search_term;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        search_term = read!string();
    }
}

final class UCantConnectToPeer : UMessage
{
    const uint    token;
    const string  username;

    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username);

        token    = read!uint();
        username = read!string();
    }
}

final class UUnknownMessage : UMessage
{
    this(in immutable(ubyte)[] in_buf, in string in_username) scope
    {
        super(in_buf, in_username, Log.disabled);

        writeln(
            "[MSG] Unimplemented message code ", red, code, norm,
            " from user ", blue, in_username, norm, " with length ",
            in_buf.length
        );
        if (log_msg_rx && code in log_msg_codes) writeln(red, hex, norm);
    }
}


// Outgoing Messages

abstract class SMessage
{
    const uint code;
    private Appender!(immutable(ubyte)[]) out_buf;

    this(in uint code) scope
    {
        this.code = code;
        write!uint(code);
    }

    string name() scope
    {
        const cls_name = typeid(this).name;
        foreach_reverse (i; 0 .. cls_name.length)
            if (cls_name[i] == '.')
                return cls_name[i + 1 .. $];
        return cls_name;
    }

    char[] hex() scope
    {
        // --log tx
        auto output = new char[out_buf[].length * 3];
        foreach (i, ref c; out_buf) {
            auto j = i * 3;
            output[j++] = hexDigits[c >> 4];
            output[j++] = hexDigits[c & 15];
            output[j++] = ' ';
        }
        return output[0 .. $ - 1];
    }

    const bytes() scope
    {
        return out_buf[];
    }

    private void write(T)(in T value) scope
        if (is(T == bool) || is(T == ubyte) || is(T == ushort)
            || is(T == int) || is(T == uint) || is(T == string))
    {
        static if (is(T == string)) {
            write!uint(cast(uint) value.length);
            out_buf ~= cast(immutable(ubyte)[]) value;
        }
        else {
            out_buf ~= value.nativeToLittleEndian[];
        }
    }
}

final class SLoginAccepted : SMessage
{
    this(in string motd, in uint ip_address, in ubyte[16] checksum,
         in bool is_supporter) scope
    {
        super(Login);

        const success = true;

        write!bool(success);
        write!string(motd);
        write!uint(ip_address);
        write!string(checksum.toHexString!(LetterCase.lower));
        write!bool(is_supporter);
    }
}

final class SLoginRejected : SMessage
{
    this(in LoginRejection rejection) scope
    {
        super(Login);

        const success = false;

        write!bool(success);
        write!string(rejection.reason);

        if (rejection.detail !is null)
            write!string(rejection.detail);
    }
}

final class SGetPeerAddress : SMessage
{
    this(in string username, in uint ip_address, in uint port,
         in uint obfuscation_type, in ushort obfuscated_port) scope
    {
        super(GetPeerAddress);

        write!string(username);
        write!uint(ip_address);
        write!uint(port);
        write!uint(obfuscation_type);
        write!ushort(obfuscated_port);
    }
}

final class SWatchUser : SMessage
{
    this(in string username, in bool exists, in uint status,
         in uint upload_speed, in uint num_files, in uint num_folders) scope
    {
        super(WatchUser);

        write!string(username);
        write!bool(exists);
        if (!exists)
            return;

        write!uint(status);
        write!uint(upload_speed);
        write!uint(0);  // upload_number, obsolete
        write!uint(0);  // unknown, obsolete
        write!uint(num_files);
        write!uint(num_folders);
        if (status > 0) write!string("");  // country_code, obsolete
    }
}

final class SGetUserStatus : SMessage
{
    this(in string username, in uint status, in bool privileged) scope
    {
        super(GetUserStatus);

        write!string(username);
        write!uint(status);
        write!bool(privileged);
    }
}

final class SSayChatroom : SMessage
{
    this(in string room_name, in string username, in string message) scope
    {
        super(SayChatroom);

        write!string(room_name);
        write!string(username);
        write!string(message);
    }
}

final class SRoomList : SMessage
{
    this(in RoomStats[] rooms,
         in RoomStats[] rooms_owner,
         in RoomStats[] rooms_member,
         in string[] rooms_operator) scope
    {
        super(RoomList);

        write!uint(cast(uint) rooms.length);
        foreach (ref room; rooms)
            write!string(room.name);

        write!uint(cast(uint) rooms.length);
        foreach (ref room; rooms)
            write!uint(room.num_users);

        write!uint(cast(uint) rooms_owner.length);
        foreach (ref room; rooms_owner)
            write!string(room.name);

        write!uint(cast(uint) rooms_owner.length);
        foreach (ref room; rooms_owner)
            write!uint(room.num_users);

        write!uint(cast(uint) rooms_member.length);
        foreach (ref room; rooms_member)
            write!string(room.name);

        write!uint(cast(uint) rooms_member.length);
        foreach (ref room; rooms_member)
            write!uint(room.num_users);

        write!uint(cast(uint) rooms_operator.length);
        foreach (ref room_name; rooms_operator)
            write!string(room_name);
    }
}

final class SJoinRoom : SMessage
{
    this(in string room_name, in User[string] users, in string owner = null,
         in string[] operators = null) scope
    {
        super(JoinRoom);

        write!string(room_name);
        const n = cast(uint) users.length;

        write!uint(n);
        foreach (ref user; users) write!string(user.username);

        write!uint(n);
        foreach (ref user; users) write!uint(user.status);

        write!uint(n);
        foreach (ref user; users)
        {
            write!uint(user.upload_speed);
            write!uint(0);  // upload_number, obsolete
            write!uint(0);  // unknown, obsolete
            write!uint(user.num_files);
            write!uint(user.num_folders);
        }

        write!uint(n);
        foreach (ref user; users) write!uint(user.upload_slots_full);

        write!uint(n);
        foreach (ref user; users) write!string("");  // country_code, obsolete

        if (owner is null)
            return;

        write!string(owner);

        write!uint(cast(uint) operators.length);
        foreach (ref username; operators) write!string(username);
    }
}

final class SLeaveRoom : SMessage
{
    this(in string room_name) scope
    {
        super(LeaveRoom);

        write!string(room_name);
    }
}

final class SUserJoinedRoom : SMessage
{
    this(in string room_name, in string username, in uint status,
         in uint upload_speed, in uint upload_slots_full, in uint num_files,
         in uint num_folders) scope
    {
        super(UserJoinedRoom);

        write!string(room_name);
        write!string(username);
        write!uint(status);
        write!uint(upload_speed);
        write!uint(0);     // upload_number, obsolete
        write!uint(0);     // unknown, obsolete
        write!uint(num_files);
        write!uint(num_folders);
        write!uint(upload_slots_full);
        write!string("");  // country_code, obsolete
    }
}

final class SUserLeftRoom : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(UserLeftRoom);

        write!string(room_name);
        write!string(username);
    }
}

final class SConnectToPeer : SMessage
{
    this(in string username, in string conn_type, in uint ip_address,
         in uint port, in uint token, in bool privileged,
         in uint obfuscation_type, in uint obfuscated_port) scope
    {
        super(ConnectToPeer);

        write!string(username);
        write!string(conn_type);
        write!uint(ip_address);
        write!uint(port);
        write!uint(token);
        write!bool(privileged);
        write!uint(obfuscation_type);
        write!uint(obfuscated_port);
    }
}

final class SMessageUser : SMessage
{
    this(in uint message_id, in SysTime timestamp, in string username,
         in string message, in bool is_new_message) scope
    {
        super(MessageUser);

        const unix_timestamp = timestamp.toUnixTime;

        write!uint(message_id);
        write!uint(
            cast(uint) (unix_timestamp > uint.max ? uint.max : unix_timestamp)
        );
        write!string(username);
        write!string(message);
        write!bool(is_new_message);
    }
}

final class SFileSearch : SMessage
{
    this(in string username, in uint token, in string search_term) scope
    {
        super(FileSearch);

        write!string(username);
        write!uint(token);
        write!string(search_term);
    }
}

final class SSendConnectToken : SMessage
{
    this(in string username, in uint token) scope
    {
        super(SendConnectToken);

        write!string(username);
        write!uint(token);
    }
}

final class SGetUserStats : SMessage
{
    this(in string username, in uint upload_speed, in uint num_files,
         in uint num_folders) scope
    {
        super(GetUserStats);

        write!string(username);
        write!uint(upload_speed);
        write!uint(0);  // upload_number, obsolete
        write!uint(0);  // unknown, obsolete
        write!uint(num_files);
        write!uint(num_folders);
    }
}

final class SUploadSlotsFull : SMessage
{
    this(in string username, in uint slots_full) scope
    {
        super(UploadSlotsFull);

        write!string(username);
        write!uint(slots_full);
    }
}

final class SRecommendations : SMessage
{
    this(in LimitedRecommendations recommendations) scope
    {
        super(Recommendations);

        write!uint(cast(uint) recommendations.descending_items.length);
        foreach (ref recommendation; recommendations.descending_items)
        {
            write!string(recommendation.item);
            write!int(recommendation.rating);
        }
        write!uint(cast(uint) recommendations.ascending_items.length);
        foreach (ref recommendation; recommendations.ascending_items)
        {
            write!string(recommendation.item);
            write!int(recommendation.rating);
        }
    }
}

final class SMyRecommendations : SMessage
{
    this(in string[] recommendations) scope
    {
        super(MyRecommendations);

        write!uint(cast(uint) recommendations.length);
        foreach (ref item; recommendations)
        {
            write!string(item);
        }
    }
}

final class SGlobalRecommendations : SMessage
{
    this(in LimitedRecommendations recommendations) scope
    {
        super(GlobalRecommendations);

        write!uint(cast(uint) recommendations.descending_items.length);
        foreach (ref recommendation; recommendations.descending_items)
        {
            write!string(recommendation.item);
            write!int(recommendation.rating);
        }
        write!uint(cast(uint) recommendations.ascending_items.length);
        foreach (ref recommendation; recommendations.ascending_items)
        {
            write!string(recommendation.item);
            write!int(recommendation.rating);
        }
    }
}

final class SUserInterests : SMessage
{
    this(in string user,
         in string[] liked_items,
         in string[] hated_items) scope
    {
        super(UserInterests);

        write!string(user);

        write!uint(cast(uint) liked_items.length);
        foreach (ref item; liked_items) write!string(item);

        write!uint(cast(uint) hated_items.length);
        foreach (ref item; hated_items) write!string(item);
    }
}

final class SRelogged : SMessage
{
    this() scope
    {
        super(Relogged);
    }
}

final class SSimilarRecommendations : SMessage
{
    this(in string recommendation, in string[] similar_recommendations) scope
    {
        super(SimilarRecommendations);

        write!string(recommendation);
        write!uint(cast(uint) similar_recommendations.length);
        foreach (ref similar_recommendation; similar_recommendations)
            write!string(similar_recommendation);
    }
}

final class SAdminMessage : SMessage
{
    this(in string message) scope
    {
        super(AdminMessage);

        write!string(message);
    }
}

final class SPlaceInLineRequest : SMessage
{
    this(in string username, in uint token) scope
    {
        super(PlaceInLineRequest);

        write!string(username);
        write!uint(token);
    }
}

final class SPrivilegedUsers : SMessage
{
    this(in string[] users) scope
    {
        super(PrivilegedUsers);

        write!uint(cast(uint) users.length);
        foreach (ref username; users)
            write!string(username);
    }
}

final class SParentMinSpeed : SMessage
{
    this(in uint speed) scope
    {
        super(ParentMinSpeed);

        write!uint(speed);
    }
}

final class SParentSpeedRatio : SMessage
{
    this(in uint ratio) scope
    {
        super(ParentSpeedRatio);

        write!uint(ratio);
    }
}

final class SCheckPrivileges : SMessage
{
    this(in Duration duration) scope
    {
        super(CheckPrivileges);

        const duration_value = duration.total!"seconds";
        write!uint(
            cast(uint) (duration_value > uint.max ? uint.max : duration_value)
        );
    }
}

final class SEmbeddedMessage : SMessage
{
    this(in SMessage distributed_message) scope
    {
        super(EmbeddedMessage);

        write!ubyte(cast(ubyte) distributed_message.code);
        out_buf ~= distributed_message.bytes[uint.sizeof .. $];
    }
}

final class SPossibleParents : SMessage
{
    this(in InternetAddress[string] parents) scope
    {
        super(PossibleParents);

        write!uint(cast(uint) parents.length);
        foreach (ref username, ref address; parents) {
            write!string(username);
            write!uint(address.addr);
            write!uint(address.port);
        }
    }
}

final class SWishlistInterval : SMessage
{
    this(in Duration interval) scope
    {
        super(WishlistInterval);

        const interval_value = interval.total!"seconds";
        write!uint(
            cast(uint) (interval_value > uint.max ? uint.max : interval_value)
        );
    }
}

final class SSimilarUsers : SMessage
{
    this(in SimilarUser[] users) scope
    {
        super(SimilarUsers);

        write!uint(cast(uint) users.length);
        foreach (ref user; users)
        {
            write!string(user.username);
            write!uint(user.rating);
        }
    }
}

final class SItemRecommendations : SMessage
{
    this(in string item, in Recommendation[] recommendations) scope
    {
        super(ItemRecommendations);

        write!string(item);
        write!uint(cast(uint) recommendations.length);

        foreach (ref recommendation; recommendations)
        {
            write!string(recommendation.item);
            write!int(recommendation.rating);
        }
    }
}

final class SItemSimilarUsers : SMessage
{
    this(in string item, in string[] usernames) scope
    {
        super(ItemSimilarUsers);

        write!string(item);
        write!uint(cast(uint) usernames.length);
        foreach (ref username; usernames) write!string(username);
    }
}

final class SRoomTickers : SMessage
{
    this(in string room_name, in RoomTicker[] tickers) scope
    {
        super(RoomTickers);

        write!string(room_name);
        write!uint(cast(uint) tickers.length);
        foreach (ref ticker; tickers) {
            write!string(ticker.username);
            write!string(ticker.content);
        }
    }
}

final class SRoomTickerAdded : SMessage
{
    this(in string room_name, in string username, in string content) scope
    {
        super(RoomTickerAdded);

        write!string(room_name);
        write!string(username);
        write!string(content);
    }
}

final class SRoomTickerRemoved : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(RoomTickerRemoved);

        write!string(room_name);
        write!string(username);
    }
}

final class SUserPrivileged : SMessage
{
    this(in string username, in bool privileged) scope
    {
        super(UserPrivileged);

        write!string(username);
        write!bool(privileged);
    }
}

final class SAckNotifyPrivileges : SMessage
{
    this(in uint token) scope
    {
        super(AckNotifyPrivileges);

        write!uint(token);
    }
}

final class SResetDistributed : SMessage
{
    this() scope
    {
        super(ResetDistributed);
    }
}

final class SRoomMembers : SMessage
{
    this(in string room_name, in string[] usernames) scope
    {
        super(RoomMembers);

        write!string(room_name);
        write!uint(cast(uint) usernames.length);
        foreach (ref username; usernames) write!string(username);
    }
}

final class SAddRoomMember : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(AddRoomMember);

        write!string(room_name);
        write!string(username);
    }
}

final class SRemoveRoomMember : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(RemoveRoomMember);

        write!string(room_name);
        write!string(username);
    }
}

final class SRoomMembershipGranted : SMessage
{
    this(in string room_name) scope
    {
        super(RoomMembershipGranted);

        write!string(room_name);
    }
}

final class SRoomMembershipRevoked : SMessage
{
    this(in string room_name) scope
    {
        super(RoomMembershipRevoked);

        write!string(room_name);
    }
}

final class SEnableRoomInvitations : SMessage
{
    this(in bool enable) scope
    {
        super(EnableRoomInvitations);

        write!bool(enable);
    }
}

final class SChangePassword : SMessage
{
    this(in string password) scope
    {
        super(ChangePassword);

        write!string(password);
    }
}

final class SAddRoomOperator : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(AddRoomOperator);

        write!string(room_name);
        write!string(username);
    }
}

final class SRemoveRoomOperator : SMessage
{
    this(in string room_name, in string username) scope
    {
        super(RemoveRoomOperator);

        write!string(room_name);
        write!string(username);
    }
}

final class SRoomOperatorshipGranted : SMessage
{
    this(in string room_name) scope
    {
        super(RoomOperatorshipGranted);

        write!string(room_name);
    }
}

final class SRoomOperatorshipRevoked : SMessage
{
    this(in string room_name) scope
    {
        super(RoomOperatorshipRevoked);

        write!string(room_name);
    }
}

final class SRoomOperators : SMessage
{
    this(in string room_name, in string[] usernames) scope
    {
        super(RoomOperators);

        write!string(room_name);
        write!uint(cast(uint) usernames.length);
        foreach (ref username; usernames) write!string(username);
    }
}

final class SGlobalRoomMessage : SMessage
{
    this(in string room_name, in string username, in string message) scope
    {
        super(GlobalRoomMessage);

        write!string(room_name);
        write!string(username);
        write!string(message);
    }
}

final class SRelatedSearch : SMessage
{
    this(in string search_term, in RelatedSearchTerm[] related_terms) scope
    {
        super(RelatedSearch);

        write!string(search_term);
        write!uint(cast(uint) related_terms.length);
        foreach (ref search; related_terms)
        {
            write!string(search.term);
            write!uint(search.score);
        }
    }
}

final class SExcludedSearchPhrases : SMessage
{
    this(in string[] phrases) scope
    {
        super(ExcludedSearchPhrases);

        write!uint(cast(uint) phrases.length);
        foreach (ref phrase; phrases) write!string(phrase);
    }
}

final class SCantConnectToPeer : SMessage
{
    this(in uint token) scope
    {
        super(CantConnectToPeer);

        write!uint(token);
    }
}

final class SCantCreateRoom : SMessage
{
    this(in string room_name) scope
    {
        super(CantCreateRoom);

        write!string(room_name);
    }
}

final class SDistribSearch : SMessage
{
    this(in string username, in uint token, in string search_term) scope
    {
        super(DistribSearch);

        write!uint('1');  // Identifier
        write!string(username);
        write!uint(token);
        write!string(search_term);
    }
}

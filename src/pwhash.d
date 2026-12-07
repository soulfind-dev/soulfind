// SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.pwhash;
@safe:

import core.atomic : atomicLoad, atomicStore;
import std.algorithm : splitter;
import std.array : Appender;
import std.bitmanip : nativeToBigEndian;
import std.conv : ConvException, text, to;
import std.digest : LetterCase, secureEqual, toHexString;
import std.digest.hmac : HMAC;
import std.digest.sha : SHA512;
import std.parallelism : Task, task, TaskPool, totalCPUs;
import std.random : unpredictableSeed;

private alias HashTask    = Task!(hash_password_task, shared(bool)*, string,
                                  string, uint)*;
private alias VerifyTask  = Task!(verify_password_task, shared(bool)*, string,
                                  string)*;

private alias HashCallback    = void delegate(string, string);
private alias VerifyCallback  = void delegate(string, bool, uint);

private HashTask[HashCallback]       hash_password_tasks;
private VerifyTask[VerifyCallback]   verify_password_tasks;
private Appender!(HashCallback[])    hash_password_tasks_to_remove;
private Appender!(VerifyCallback[])  verify_password_tasks_to_remove;
private TaskPool                     pool;

struct VerifyPasswordResult
{
    bool  matches;
    uint  iterations;
}

private void init_pool()
{
    if (pool !is null)
        return;

    pool = new TaskPool(totalCPUs > 1 ? totalCPUs - 1 : 1);
    pool.isDaemon = true;
}

string create_salt()
{
    enum length = 16;
    ubyte[length] salt;
    ubyte offset;

    foreach (_; 0 .. length / uint.sizeof) {
        // unpredictableSeed is cryptographically secure on all operating
        // systems we care about (Linux, macOS, Windows, BSDs) in recent
        // D versions
        salt[offset .. offset + uint.sizeof] = unpredictableSeed
            .nativeToBigEndian;
        offset += uint.sizeof;
    }

    return toHexString!(LetterCase.lower)(cast(ubyte[]) salt);
}

string hash_password(string password, string salt, uint iterations)
{
    enum algorithm = "pbkdf2-sha512";
    auto hmac = HMAC!SHA512(cast(immutable(ubyte)[]) password);
    auto digest = hmac
        .put(cast(immutable(ubyte)[]) salt)
        .put(1.nativeToBigEndian)
        .finish();

    auto iter_digest = digest;
    foreach (i; 1 .. iterations) {
        iter_digest = hmac.put(iter_digest).finish();
        foreach (n, ref c; digest) c ^= iter_digest[n];
    }

    // PHC string format
    return text(
        "$", algorithm, "$i=", iterations, "$", salt, "$",
        digest.toHexString!(LetterCase.lower)
    );
}

void hash_password_async(string password, string salt, uint iterations,
                         HashCallback callback)
{
    auto cancel = new shared bool;
    auto task = task!hash_password_task(cancel, password, salt, iterations);

    init_pool();
    pool.put(task);
    hash_password_tasks[callback] = task;
}

VerifyPasswordResult verify_password(string hash, string password)
{
    VerifyPasswordResult result;
    auto hash_parts = hash.splitter("$");

    if (hash_parts.empty || hash_parts.front.length != 0)
        return result;

    hash_parts.popFront();

    if (hash_parts.empty || hash_parts.front != "pbkdf2-sha512")
        return result;

    hash_parts.popFront();

    if (hash_parts.empty)
        return result;

    foreach (ref param; hash_parts.front.splitter(",")) {
        auto parts = param.splitter("=");
        if (parts.empty || parts.front != "i")
            continue;

        parts.popFront();

        if (parts.empty)
            continue;

        try result.iterations = parts.front.to!uint; catch (ConvException) {}
    }
    if (result.iterations == 0)
        return result;

    hash_parts.popFront();

    if (hash_parts.empty)
        return result;

    const salt = hash_parts.front;
    const current_hash = hash_password(password, salt, result.iterations);
    result.matches = secureEqual(current_hash, hash);
    return result;
}

void verify_password_async(string hash, string password,
                           VerifyCallback callback)
{
    auto cancel = new shared bool;
    auto task = task!verify_password_task(cancel, hash, password);

    init_pool();
    pool.put(task);
    verify_password_tasks[callback] = task;
}

void cancel_password_task(HashCallback callback)
{
    if (callback !in hash_password_tasks)
        return;

    auto cancel = hash_password_tasks[callback].args[0];
    atomicStore(*cancel, true);
}

void cancel_password_task(VerifyCallback callback)
{
    if (callback !in verify_password_tasks)
        return;

    auto cancel = verify_password_tasks[callback].args[0];
    atomicStore(*cancel, true);
}

void process_password_tasks()
{
    foreach (ref callback, ref task; hash_password_tasks) {
        if (!task.done)
            continue;

        const cancel = task.args[0];
        const result = task.yieldForce;
        hash_password_tasks_to_remove ~= callback;

        if (!atomicLoad(*cancel))
            callback(result.password, result.hash);
    }

    foreach (ref callback, ref task; verify_password_tasks) {
        if (!task.done)
            continue;

        const cancel = task.args[0];
        const result = task.yieldForce;
        verify_password_tasks_to_remove ~= callback;

        if (!atomicLoad(*cancel))
            callback(result.password, result.matches, result.iterations);
    }

    foreach (ref callback; hash_password_tasks_to_remove)
        hash_password_tasks.remove(callback);

    foreach (ref callback; verify_password_tasks_to_remove)
        verify_password_tasks.remove(callback);

    hash_password_tasks_to_remove.clear();
    verify_password_tasks_to_remove.clear();
}


// Threaded Tasks

private struct TaskResult
{
    string  hash;
    string  password;
    bool    matches;
    uint    iterations;
}

TaskResult hash_password_task(shared(bool)* cancel, string password,
                              string salt, uint iterations)
{
    if (atomicLoad(*cancel))
        return TaskResult.init;

    const hash = hash_password(password, salt, iterations);
    return TaskResult(hash, password);
}

TaskResult verify_password_task(shared(bool)* cancel, string hash,
                                string password)
{
    if (atomicLoad(*cancel))
        return TaskResult.init;

    const result = verify_password(hash, password);
    return TaskResult(hash, password, result.matches, result.iterations);
}

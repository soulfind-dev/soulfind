// SPDX-FileCopyrightText: 2024-2025 Soulfind Contributors
// SPDX-FileCopyrightText: 2005-2017 SeeSchloss <seeschloss@seeschloss.org>
// SPDX-License-Identifier: GPL-3.0-or-later


module soulfind.main;
@safe:

// Shared variable due to Ctrl+C creating a new thread on Windows
shared bool running = true;

@trusted
private void setup_signal_handler()
{
    version (Posix) {
        import core.sys.posix.signal : sigaction, sigaction_t, SIGHUP, SIGINT,
                                       SIGTERM;

        extern(C) void handle_termination(int) {
            import core.atomic : atomicStore;
            atomicStore(running, false);
        }

        sigaction_t act;
        act.sa_handler = &handle_termination;

        sigaction(SIGINT, &act, null);
        sigaction(SIGTERM, &act, null);
        sigaction(SIGHUP, &act, null);  // Terminal was closed
    }
    version (Windows) {
        import core.sys.windows.windows : SetConsoleCtrlHandler;

        extern(Windows) int handle_ctrl(uint) nothrow {
            import core.atomic : atomicStore;
            atomicStore(running, false);
            return true;
        }
        SetConsoleCtrlHandler(&handle_ctrl, true);
    }
}

private int main(string[] args)
{
    version (Have_soulfind_server) import soulfind.server : run;
    version (Have_soulfind_setup)  import soulfind.setup  : run;

    setup_signal_handler();

    return run(args);
}

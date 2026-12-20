<!--
  SPDX-FileCopyrightText: 2024-2026 Soulfind Contributors
  SPDX-FileCopyrightText: 2005 SeeSchloss <seeschloss@seeschloss.org>
  SPDX-License-Identifier: GPL-3.0-or-later
-->

# Building

Soulfind is portable software that compiles on any operating system D supports,
including Linux, Windows, macOS and *BSD.


## Dependencies

Ensure the following dependencies are available:
 - `ldc`, `dmd` or `gdc` for compiler
 - `dub` for build system
 - `sqlite3` for database

You can download a compiler for Windows and macOS on [dlang.org](https://dlang.org/download.html).
The dub build system is included. On other systems, use a package manager to
install the dependencies.

On Windows and macOS, the sqlite3 library shipped with the system is used. No
separate sqlite3 installation is necessary.

On other systems, you must additionally install `gcc` for linking.


## Compiling a Binary

To compile Soulfind, run:

```sh
dub build
```

To compile a release binary with optimal adjustments on supported platforms
(Link Time Optimization, statically compiled), run:

```sh
dub build -b release-static
```

Once compiled, binaries are available in the `bin/` folder.


## Compiling and Running

To compile and run the server in a single command:

```sh
dub run :server
```

To compile and run the CLI server management tool in a single command:

```sh
dub run :setup
```


## Using a Different Compiler

Set the DC environment variable to use a specific compiler:

```sh
DC=ldc2 dub build
```

```sh
DC=dmd dub build
```

```sh
DC=gdc dub build
```


## Build Profiling

To identify parts of the codebase that take the longest to compile and have
deep call stacks, run:

```sh
dub build -b profile-build :server
```

This will emit a `tracebuild.json` file in the project root. You can inspect
the file with tools that support the Chrome Trace Event format, such as
[Perfetto](https://ui.perfetto.dev/).


## Runtime Profiling

To identify where CPU time is spent during runtime, run the server with
profiling enabled:

```sh
rm -f trace.* | dub run -b profile :server
```

After exiting, use [profdump](http://profdump.dub.pm/) to list functions using
the most CPU time:

```sh
dub run profdump -- --blame
```

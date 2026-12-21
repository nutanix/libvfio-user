# AGENTS.md

## Project

libvfio-user implements the server-side of the
[vfio-user protocol](https://www.qemu.org/docs/master/interop/vfio-user.html)
and provides an API for implementing such devices. Read `docs/develop.md`
before changing behavior. The library API is not a stable ABI. The wire
protocol is.

| Path | What it is |
| --- | --- |
| `lib/` | Server implementation |
| `include/libvfio-user.h` | Public API. Document new functions here. |
| `include/vfio-user.h` | Protocol definitions. Do not change. |
| `test/py/` | Tests for new behavior |
| `samples/` | Example servers |
| `docs/` | Documentation |

Read `CONTRIBUTING.md` before making changes. How to run tests is
`docs/testing.md`.

## Setup

Dependencies: `meson` (>= 0.53), `ninja`, `gcc` or `clang`, `libjson-c-dev`,
`libcmocka-dev`, `python3-pytest` (the `pytest-3` binary), `flake8`, and
`valgrind`. `json-c` and `cmocka` are the only library dependencies. Do not
add another without discussion.

## While editing

Configure once and iterate:

```
meson setup build -Dtran-pipe=true
ninja -C build
meson test -C build --print-errorlogs
```

Run a single Python test by name, for example
`meson test -C build test_quiesce.py`. Debug builds compile with `-Werror`.
The inner loop does not need AddressSanitizer or valgrind.

Before opening the pull request, run `make pre-push`. That deletes `build/`
and repeats the build under AddressSanitizer, scan-build, clang, gcc, and
valgrind. It is the same check GitHub CI runs. CI also runs `misspell-fixer`.

## Tests and docs

Put new behavioral tests in `test/py/test_<topic>.py` and add the filename to
`python_tests` in `test/py/meson.build`. Give the test a docstring that says
what is being checked. Extend an existing C test under `test/` only when the
change is inside that test's area.

Document a new public function with a block comment in `include/libvfio-user.h`,
including `@returns` and the `errno` values, matching the comments already there.

## Style

Match the surrounding function. The usual C style is four-space indent, the
return type on its own line, and the brace on the next line. There is no
formatter config; do not add one, and do not reformat lines you are not
changing. Python tests star-import `libvfio_user`; flake8 ignores
`F405,F403,E128,E131,E127` for that.

## Pull requests

Target `master`. Pull requests are squash-merged, so keep each one to a
single logical change and write the title as the commit subject that should
land on `master`.

Sign off every commit (`git commit -s`). State in the commit message whether
AI was used.

In the pull request body, say what changed, why, and which `meson test`
invocation you ran. Use `Fixes #N` when the pull request closes an issue.
Say so explicitly if the public API changed.

Do not write that tests or linting were run, or that they passed. Those checks
are expected to have been run. A write-up of flake8, scan-build, clang, gcc,
AddressSanitizer, valgrind, pass counts, or how the new tests behave on
`master` only adds noise and makes the reviewer's work harder. If a check
failed, say what failed and why it was not address. The pull request is not
ready for review unless that failure is stated. A draft may have failing tests.

## Issues

Every open issue is eligible. Use the issue body as the spec: current
behavior, expected behavior, and how to tell the change is done.

If the issue cannot be completed without changing the wire protocol, adding
a dependency, or making another change that `CONTRIBUTING.md` says to discuss
first, comment on the issue and stop.

## Do not

* Change `include/vfio-user.h` or any on-wire layout, command number, or flag.
* Rewrite unrelated code, reformat a file, or edit an existing copyright header.
* Commit `build/`, `out/`, `tmp/`, or editor swap files.
* Add a dependency, a meson option, or a CI job.

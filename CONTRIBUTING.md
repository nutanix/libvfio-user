# Contributing to libvfio-user

Thanks for your interest in improving libvfio-user.

## Discussing changes

File an [issue](https://github.com/nutanix/libvfio-user/issues/) before starting
substantial work, or open a draft PR early so the change can be discussed.
Development is also discussed on the libvfio-user-devel@nongnu.org mailing list
and on Slack/IRC (see the project README).

## Pull requests

* Keep each PR focused on a single logical change.
* Build with `meson build && ninja -C build` and run the tests.
* Run `make pre-push` before pushing; it performs the same checks as CI.
* Mark commits with `Signed-off-by` (`git commit -s`), signalling agreement
  with the Developer Certificate of Origin v1.1.
* Update documentation and tests when behaviour changes.

## AI-assisted contributions

AI tools may be used to help write code or documentation, but the submitter is
fully responsible for the result. Before opening a PR you must read, understand,
and verify every line of the change, run the checks above, and disclose in the
PR description that AI assistance was used. Bulk or speculative
machine-generated PRs that have not been reviewed and validated by a human are
not acceptable. Maintainers may close contributions that do not meet this bar.

See [Developing with libvfio-user](docs/develop.md) and
[Testing](docs/testing.md) for more details.

# Contributing to libvfio-user

Thanks for your interest in improving libvfio-user.

## Discussing changes

File an [issue](https://github.com/nutanix/libvfio-user/issues/) before starting
substantial work, or open a draft PR early so the change can be discussed.
Development is also discussed on Slack (see the project README).

## Pull requests

* Keep each PR focused on a single logical change.
* Run `make pre-push` before pushing; it performs the same checks as CI.
* Mark commits with `Signed-off-by` (`git commit -s`), signalling agreement
  with the Developer Certificate of Origin v1.1.
* Update documentation and tests when behaviour changes.
* Protocol specification changes must be discussed and approved in the [QEMU
  delevopment mailing](list qemu-devel@nongnu.org) since this is where the
  protocol definition lives and because QEMU itself may require modifications.
  You are welcome to discuss protocol changes in libvfio-user first before
  taking it to the mailing list.
* When addressing review comments, don't force push, instead add a fixup commit
  explaining which review comments you addressed and how. Fixup commits will
  be squashed before merging.

## AI-assisted contributions

AI tools may be used to help write code or documentation, but the submitter is
fully responsible for the result. Before opening a PR you must read,
understand, and verify every line of the change, run the checks above, disclose
in the PR description that AI assistance was used and add an `Assisted-by` tag
to the commit message. Bulk or speculative machine-generated PRs that have not
been reviewed and validated by a human are not acceptable. Maintainers may
close contributions that do not meet this bar.

See [Developing with libvfio-user](docs/develop.md) and
[Testing](docs/testing.md) for more details.

---
title: "Two Trust Decisions in the Wrong Order — OpenSSH on musl and Moby's Decompression Path"
description: "A technical deep dive into the mechanisms behind CVE-2026-123158 and CVE-2026-41567: why an OpenSSH password check accepted a locked account on musl without PAM, and why a Moby archive upload resolved xz from the container instead of the host."
date: 2026-11-28
type: "Analysis · Infrastructure"
category: "Red Team"
difficulty: "Intermediate"
readingTime: 15
tags: [openssh, musl, pam, cve-2026-123158, moby, docker, cve-2026-41567, container-security, authentication-bypass, decompression]
draft: false
---

## The premise

Two techniques that look unrelated — an SSH password check that accepts a locked account and a container archive upload that executes a host binary — chained together into a full system compromise. Neither is exotic. Neither requires a memory-corruption exploit. Both are failures of ordering: a component accepted a value from one trust domain and used it to make a decision in another.

The first technique exploits a mismatch between what the account database says about a password field and what the authentication path does with it. The second exploits a mismatch between which filesystem owns a decompression helper and which filesystem the daemon consults. Separately, each is a known issue with a vendor fix. Together, they turn an unauthenticated network position into daemon-context code execution.

The full penetration test that used this chain is documented here: **[SSH Bypass to Container Root — Firefox Credentials and a Trojanized xz →](/projects/doubletake-ssh-firefox-moby)**.

## Part One — The SSH Authentication Bypass

### What the account state represents

On a Unix-like system, the password field in the account database is not a password. It is a directive to the authentication stack. A value such as `$6$...` tells the system to derive a hash with a specific algorithm and salt. An asterisk (`*`) is a marker that password authentication is not intended to succeed for that account. It is not an empty password and it is not a wildcard.

The vulnerable path in OpenSSH's password check hashes the supplied password and compares it with the stored field. When the stored field cannot provide a usable salt, the code can borrow a salt from another account's field. In the musl `crypt()` implementation, a password longer than 256 bytes makes `crypt()` return `*` as an error indicator. If the target account's stored field is also `*`, the comparison succeeds.

This is why the account state matters. The bypass does not require guessing a password. It requires an account whose field is `*`, another account whose field is a valid `$5$` or `$6$` hash to borrow salt from, password authentication enabled, and musl without PAM.

### Which components intervene

Three components decide whether the bypass is reachable: the C library's `crypt()` behavior, the OpenSSH server's password-authentication path, and the PAM configuration. PAM, when active, owns the password check and does not hand the raw comparison to the same musl path. When PAM is absent or `UsePAM no` is set, OpenSSH performs the comparison itself against the account field.

musl is not a drop-in replacement for glibc here. Its `crypt()` returns the `*` error indicator for overlong inputs in the range that the advisory documents (257–1,024 bytes). On a glibc system the same input does not produce the same indicator, which is why Debian, Ubuntu, and Fedora are outside the affected set.

### Manufacturer conditions versus observed conditions

The Alpine advisory and the OpenSSH 10.6p2 release notes list the conditions together: musl libc, PAM unavailable or disabled, `PasswordAuthentication yes`, a target account with `*` as its password field, and another account with a `$5$` or `$6$` hash. OpenSSH's release note describes the change as avoiding the bypass in `sshd`, and the maintainers characterize the root cause as outside `sshd` but exploitable through it.

On the assessed host, the observed conditions matched: OpenSSH 10.6, Alpine (musl), no PAM, the `alpine` account reachable by password with a 300-byte input. The PoC returned a session. The bypass was not a theoretical match; it was the entry point.

### Consequence

The consequence is an authentication decision made in the wrong order: the server established that the supplied password hashed to the same error indicator as the stored field, but it did not first establish that the stored field was a password hash. The account was never supposed to accept a password; it accepted one because both sides of the comparison degenerated to the same sentinel.


## Part Two — The Docker Decompression Path

### Who requests the operation

The operation is an archive upload to a container, either through `PUT /containers/{id}/archive` or through `docker cp -` piping a compressed archive. The caller is a user with permission to write into the container. In the assessed deployment endpoint, that user was `bob`, authenticated to the web application, which in turn issued the upload against the daemon.

This is not a remote unauthenticated vulnerability. It requires an actor who can already cause the daemon to accept an archive for a container. The security boundary that fails is not "can this actor upload an archive" but "which filesystem owns the decompressor that the daemon will execute."

### From which filesystem the helper is resolved

The daemon is supposed to resolve decompression binaries such as `xz` or `unpigz` from the host filesystem. In the affected versions, the ordering of operations causes it to resolve them from the container's filesystem instead. The container filesystem is attacker-influenced if the container image is malicious or if the container's root filesystem has been writable by the attacker.

The public description names the defect as an incorrect ordering of operations and classifies it as CWE-427, Uncontrolled Search Path Element. The daemon performs the lookup before it has established the correct trust domain for the helper binary.

### With what privileges it runs

The helper runs with the daemon's privileges, not the container's. The advisory states arbitrary code execution with full daemon privileges, including host root UID and unrestricted capabilities. That is the difference between a container-local compromise and a host-level compromise. A process confined by the container's namespaces and capability set would not reach the host root UID; a process executed by the daemon does.

### Manufacturer conditions versus observed conditions

The fixed versions are Docker Engine 29.5.1 and moby/moby v2.0.0-beta.14. The workarounds are to run only trusted images, restrict the archive endpoint with authorization plugins, and avoid piping compressed archives into containers created from untrusted images.

On the assessed host, the plant step wrote `/usr/bin/xz` through an upload with `workspace=/`. The trigger step uploaded a `.tar.xz` with `workspace=/workspace`. The daemon invoked the planted binary and the listener received a connection from the target. The observed consequence was daemon-context execution. The Project records the evidence up to that connection; the host root transcript is not in the notes, so this article does not claim a confirmed `root.txt` read.

### Consequence

The consequence is that an archive upload becomes a code-execution primitive. The actor does not need to escape the container by exploiting the kernel; the daemon executes the actor's binary outside the container's privilege boundary. The precondition is that the actor can place a binary in the container filesystem and then cause the daemon to decompress an archive for that container.

## Part Three — The Chain

The two vulnerabilities combine because each one produces a position the other can use. The SSH bypass produces an `alpine` shell. That shell reads the Firefox profile, which yields `bob`'s credentials. `bob` reaches the deployment endpoint. The endpoint writes an `xz` binary into the container filesystem with `workspace=/`. The same endpoint then uploads a compressed archive, and the daemon resolves the planted `xz` instead of the host's.

The Firefox profile is the bridge, not a third vulnerability. It is a credential-recovery step that turns an account shell into a deployment-eligible identity. The research boundary is the two trust decisions; the **[Project owns the sequence of evidence that connects them →](/projects/doubletake-ssh-firefox-moby)**.

## Detection and Defense

### Detecting the SSH bypass

The bypass leaves a successful password authentication for an account whose field is `*`. On an affected host, audit successful password logins against accounts that should not accept passwords:

```bash
# Alpine / musl, no PAM
grep 'Accepted password' /var/log/messages | while read -r line; do
  user=$(echo "$line" | awk '{print $9}')
  field=$(awk -F: -v u="$user" '$1==u {print $2}' /etc/shadow)
  [ "$field" = "*" ] && echo "BYPASS CANDIDATE: $line"
done
```

At the network layer, a single SSH connection with a password length above 256 bytes against an account with `*` is the signature. OpenSSH does not normally log password length, but the PoC's behavior is one connection, no retries.

### Detecting the Moby decompression path

The daemon's archive upload path should never execute a binary from the container filesystem. Audit container filesystems for writable system paths and unexpected `xz` / `unpigz` binaries:

```bash
docker exec <container> ls -l /usr/bin/xz /usr/bin/unpigz
```

At the daemon level, log archive uploads with the caller identity, the container ID, and the archive type. A `.tar.xz` upload from a user who just uploaded an uncompressed `plant.tar` to `workspace=/` is the sequence to alert on.

### Hardening the two decisions

For OpenSSH:

```bash
# If PAM is available
UsePAM yes
PasswordAuthentication no
```

For Moby:

```bash
# Upgrade to Docker Engine 29.5.1 or later
# Restrict the archive endpoint to trusted users
# Avoid running containers from untrusted images with writable root filesystems
```

## Key Takeaways

**1. The account state is the precondition, not the bypass.** An account with `*` in its password field should never accept a password. The bypass works because the authentication path compares against an error indicator instead of rejecting the field outright. Patching OpenSSH to 10.6p2 is necessary; disabling password authentication or enabling PAM is the durable control.

**2. musl changes the failure mode.** The same overlong password does not produce the same `*` sentinel on glibc. The vulnerable configuration is narrower than the product name: OpenSSH on glibc with PAM is not the same exposure as OpenSSH on musl without PAM.

**3. The decompression helper's filesystem is the security boundary.** A container archive upload is not just a file-write operation. If the daemon resolves `xz` from the container, the upload becomes a code-execution primitive with the daemon's privileges. The fix is to resolve the helper from the host before invoking it.

**4. The chain is built from two ordering failures, not a single bug.** OpenSSH established a comparison before establishing that the stored field was a hash. Moby established a helper before establishing which filesystem owned it. Fixing either ordering breaks the chain; fixing both is the difference between a partial exposure and a complete compromise.

**5. The Firefox profile is a bridge, not a vulnerability class.** It is a credential-recovery step that turns an account shell into a deployment-eligible identity. It belongs in the Project's evidence chain, not in the CVE analysis. The research boundary is the two trust decisions.

**Full penetration test report:** [SSH Bypass to Container Root — Firefox Credentials and a Trojanized xz →](/projects/doubletake-ssh-firefox-moby)

# spiffe-step-ssh

[![Apache 2.0 License](https://img.shields.io/github/license/spiffe/helm-charts)](https://opensource.org/licenses/Apache-2.0)
[![Development Phase](https://github.com/spiffe/spiffe/blob/main/.img/maturity/dev.svg)](https://github.com/spiffe/spiffe/blob/main/MATURITY.md#development)

Issue SSH host certificates using SPIFFE

## Client Dependencies

A working spire-agent bound to a spire-server. See [helm-chart install instructions](https://spiffe.io/docs/latest/spire-helm-charts-hardened-about/installation/#quick-start) or [general quickstart](https://spiffe.io/docs/latest/try/)

Also, the step binary needs to be installed. [Install Instructions](https://smallstep.com/docs/step-cli/installation/)

## Server

There is a helm chart available [here](https://github.com/spiffe/helm-charts-hardened/tree/main/charts/spiffe-step-ssh)

## Server Config

Each node needs its own entry, under the /sshd/<nodename> space.

Example:
```
spire-server entry create \
  -parentID spiffe://example.com/spire/agent/http_challenge/test.example.com \
  -spiffeID spiffe://example.com/sshd/test.example.com \
  -selector systemd:id:spiffe-step-ssh@main.service
```

## Install

```
make install
```

## Key Types

Host keys default to RSA 4096 and ECDSA P-384. To change them, set a space separated list of `<type>[:<bits>]` in `/etc/spiffe/step-ssh/default.env`, or in `/etc/spiffe/step-ssh/<instance>.conf` for one instance. For example, to also keep Ed25519:
```
SPIFFE_STEP_SSH_HOST_KEYS="rsa:4096 ecdsa:384 ed25519"
```

The type must be supported by `ssh-keygen`, `step` and `step-ca`.

### Checking for deprecated keys

NIST has deprecated elliptic curves smaller than 384 bits, including P-256 and Ed25519. To look for them on an SSH host or a spiffe-step-ssh server, run as root:
```
spiffe-step-ssh-check-keys
```

It changes nothing. It exits with 0 if nothing was found, 1 if something needs attention and 2 if something could not be checked.

### Replacing the CA

`step` older than v0.31.1 creates P-256 CA keys. Upgrading `step` does not change an existing CA. To replace one created by `setup-spiffe-step-ssh-server`:

1. Save the output of `spiffe-step-ssh-get-cert-authority` for both `host` and `user`.
2. Upgrade `step` to v0.31.1 or newer.
3. Create the new CA under a temporary instance name: `setup-spiffe-step-ssh-server <temporary name>`. Do not start a service for it.
4. Add the new CA lines it prints next to the old ones, in `known_hosts` on the clients and `authorized_keys` on the servers.
5. In the new `values.yaml`, change `dnsNames` to match the old `values.yaml`. Back up the old `values.yaml` and `password.txt`, move the new ones into their place, and restart `spiffe-step-ssh-server@<instance>`.
6. Once all host and user certificates have been reissued, remove the old CA lines.

## Diagram
![diagram](diagram.png)

## High Availability

There are configurations that can get you to various levels of High Availability, upto and including running two complete spiffe trust domains, two spiffe-step-ssh servers, and two spiffe-step-ssh clients.

Add into /etc/spiffe/step-ssh/a.conf
```
SPIFFE_STEP_SSH_URL=https://spiffe-step-ssh-a.example.org
SPIFFE_STEP_SSH_FETCHCA_URL=https://spiffe-step-ssh-fetchca-a.example.org
```

Add into /etc/spiffe/step-ssh/b.conf
```
SPIFFE_STEP_SSH_URL=https://spiffe-step-ssh-b.example.org
SPIFFE_STEP_SSH_FETCHCA_URL=https://spiffe-step-ssh-fetchca-b.example.org
```

Enable and Start the clients
```
systemctl enable spiffe-step-ssh@a spiffe-step-ssh@b
systemctl start spiffe-step-ssh@a spiffe-step-ssh@b
```

Add both Step CA ssh signatures into `known_hosts` on your ssh clients.

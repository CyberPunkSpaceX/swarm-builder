"""Thin paramiko wrapper with trust-on-first-use host key pinning."""
import io
import shlex

import paramiko


class HostKeyMismatch(Exception):
    pass


class _PinPolicy(paramiko.MissingHostKeyPolicy):
    """Accept an unknown key once, remember it; reject if it ever changes."""

    def __init__(self, pinned):
        self.pinned = pinned
        self.seen = None

    def missing_host_key(self, client, hostname, key):
        fp = f"{key.get_name()} {key.get_base64()}"
        if self.pinned and self.pinned != fp:
            raise HostKeyMismatch(
                f"Host key for {hostname} changed. Either the box was rebuilt or "
                "someone is in the middle. Clear the pinned key in the host settings if expected."
            )
        self.seen = fp


def _load_pkey(text):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except (paramiko.SSHException, ValueError):
            continue
    raise ValueError("Could not parse SSH private key (ed25519, ecdsa or rsa, unencrypted)")


class Session:
    def __init__(self, ip, port, user, auth, secret, pinned_key="", use_sudo=False, timeout=8):
        self.ip = ip
        self.user = user
        self.use_sudo = use_sudo and user != "root"
        self.policy = _PinPolicy(pinned_key)
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(self.policy)
        kwargs = dict(hostname=ip, port=port, username=user, timeout=timeout,
                      banner_timeout=timeout, auth_timeout=timeout,
                      allow_agent=False, look_for_keys=False)
        if auth == "password":
            kwargs["password"] = secret
        else:
            kwargs["pkey"] = _load_pkey(secret)
        self.client.connect(**kwargs)

    @property
    def new_host_key(self):
        return self.policy.seen

    def run(self, cmd, timeout=600, sudo=None):
        """Run a shell snippet. Returns (exit_code, stdout, stderr)."""
        sudo = self.use_sudo if sudo is None else sudo
        full = f"bash -c {shlex.quote(cmd)}"
        if sudo:
            full = f"sudo -n {full}"
        _stdin, stdout, stderr = self.client.exec_command(full, timeout=timeout)
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        return stdout.channel.recv_exit_status(), out, err

    def close(self):
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def open_for(client_row, host_row, secret, timeout=8):
    return Session(
        ip=host_row["ip"],
        port=client_row["ssh_port"] or 22,
        user=client_row["ssh_user"] or "root",
        auth=client_row["ssh_auth"],
        secret=secret,
        pinned_key=host_row["host_key"] or "",
        use_sudo=bool(client_row["use_sudo"]),
        timeout=timeout,
    )

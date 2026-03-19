import socket
import subprocess
import threading


class Blocker:
    """Manages iptables OUTPUT rules inside a container's network namespace."""

    def __init__(self):
        self._blocked: dict[str, list[str]] = {}  # hostname -> [resolved IPs]
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def block_host(self, hostname: str, container_id: str) -> list[str]:
        ips = self._resolve(hostname)
        pid = self._get_pid(container_id)
        blocked = []
        for ip in ips:
            r = subprocess.run(
                [
                    "nsenter", "-t", str(pid), "-n",
                    "iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP",
                ],
                capture_output=True,
            )
            if r.returncode == 0:
                blocked.append(ip)
        with self._lock:
            self._blocked[hostname] = blocked
        return blocked

    def unblock_host(self, hostname: str, container_id: str):
        with self._lock:
            ips = self._blocked.pop(hostname, [])
        if not ips:
            return
        pid = self._get_pid(container_id)
        for ip in ips:
            subprocess.run(
                [
                    "nsenter", "-t", str(pid), "-n",
                    "iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP",
                ],
                capture_output=True,
            )

    def get_blocked(self) -> list[str]:
        with self._lock:
            return list(self._blocked.keys())

    def is_blocked(self, hostname: str) -> bool:
        with self._lock:
            return hostname in self._blocked

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _resolve(hostname: str) -> list[str]:
        try:
            return list({r[4][0] for r in socket.getaddrinfo(hostname, None)})
        except Exception:
            return [hostname]

    @staticmethod
    def _get_pid(container_id: str) -> int:
        r = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Pid}}", container_id],
            capture_output=True,
            text=True,
        )
        return int(r.stdout.strip())

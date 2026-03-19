import re
import socket
import subprocess
import threading
import time
from collections import defaultdict


class DNSCache:
    def __init__(self):
        self._cache = {}
        self._lock = threading.Lock()

    def resolve(self, ip: str) -> str:
        with self._lock:
            if ip in self._cache:
                return self._cache[ip]
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ip
        with self._lock:
            self._cache[ip] = hostname
        return hostname


def _new_entry(hostname: str) -> dict:
    return {
        "hostname": hostname,
        "ips": set(),
        "count": 0,
        "last_seen": 0.0,
        "blocked": False,
        "ports": set(),
    }


class TrafficCapture:
    def __init__(self):
        self.dns = DNSCache()
        self.current_container_id: str | None = None
        self.container_ip: str | None = None
        self._traffic: dict[str, dict] = defaultdict(lambda: _new_entry(""))
        self._lock = threading.Lock()
        self._process: subprocess.Popen | None = None
        self._running = False

    # ------------------------------------------------------------------ #
    #  Docker helpers                                                      #
    # ------------------------------------------------------------------ #

    def list_containers(self) -> list[dict]:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}"],
            capture_output=True,
            text=True,
        )
        containers = []
        for line in result.stdout.strip().splitlines():
            if line:
                parts = line.split("\t")
                containers.append(
                    {
                        "id": parts[0] if len(parts) > 0 else "",
                        "name": parts[1] if len(parts) > 1 else "",
                        "image": parts[2] if len(parts) > 2 else "",
                        "status": parts[3] if len(parts) > 3 else "",
                    }
                )
        return containers

    def _get_pid(self, container_id: str) -> int:
        r = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Pid}}", container_id],
            capture_output=True,
            text=True,
        )
        return int(r.stdout.strip())

    def _get_ip(self, container_id: str) -> str:
        r = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                container_id,
            ],
            capture_output=True,
            text=True,
        )
        return r.stdout.strip()

    # ------------------------------------------------------------------ #
    #  Capture lifecycle                                                   #
    # ------------------------------------------------------------------ #

    def start(self, container_id: str) -> bool:
        self.stop()
        self.current_container_id = container_id
        self.container_ip = self._get_ip(container_id)
        pid = self._get_pid(container_id)

        # Capture all outgoing traffic from the container network namespace.
        # -n  : don't resolve names (we do it ourselves with caching)
        # -q  : quiet (less verbosity, easier to parse)
        # -l  : line-buffered output
        cmd = [
            "nsenter", "-t", str(pid), "-n",
            "tcpdump", "-l", "-n", "-q", "-i", "any",
            f"src {self.container_ip} and not arp",
        ]
        self._process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
        )
        self._running = True
        threading.Thread(target=self._reader, daemon=True).start()
        return True

    def stop(self):
        self._running = False
        if self._process:
            self._process.terminate()
            self._process = None
        self.current_container_id = None
        self.container_ip = None

    def clear(self):
        with self._lock:
            self._traffic.clear()

    # ------------------------------------------------------------------ #
    #  Packet reader                                                       #
    # ------------------------------------------------------------------ #

    # tcpdump -q output example:
    #   14:23:45.123 IP 172.17.0.2.54321 > 8.8.8.8.443: tcp 0
    _PATTERN = re.compile(r"IP6? [\d\w:.]+[.\s](\d+) > ([\d.]+)\.(\d+):")

    def _reader(self):
        assert self._process is not None
        for raw in iter(self._process.stdout.readline, ""):
            if not self._running:
                break
            m = self._PATTERN.search(raw)
            if not m:
                # Fallback simpler pattern
                m2 = re.search(r"> ([\d]+\.[\d]+\.[\d]+\.[\d]+)\.(\d+):", raw)
                if not m2:
                    continue
                dst_ip, dst_port = m2.group(1), m2.group(2)
            else:
                dst_ip, dst_port = m.group(2), m.group(3)

            hostname = self.dns.resolve(dst_ip)
            with self._lock:
                entry = self._traffic[hostname]
                entry["hostname"] = hostname
                entry["ips"].add(dst_ip)
                entry["count"] += 1
                entry["last_seen"] = time.time()
                entry["ports"].add(int(dst_port))

    # ------------------------------------------------------------------ #
    #  Data access                                                         #
    # ------------------------------------------------------------------ #

    def get_traffic_json(self) -> dict:
        with self._lock:
            result = {}
            for hostname, data in self._traffic.items():
                result[hostname] = {
                    "hostname": data["hostname"],
                    "ips": list(data["ips"]),
                    "count": data["count"],
                    "last_seen": data["last_seen"],
                    "blocked": data["blocked"],
                    "ports": sorted(data["ports"]),
                }
            return result

    def set_blocked(self, hostname: str, blocked: bool):
        with self._lock:
            if hostname in self._traffic:
                self._traffic[hostname]["blocked"] = blocked
            else:
                entry = _new_entry(hostname)
                entry["blocked"] = blocked
                self._traffic[hostname] = entry

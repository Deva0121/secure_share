"""Run the portal: python -m ssd.portal"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from ..logging_setup import setup_logging
from .config import ConfigError, load_config

log = logging.getLogger("ssd.portal")


class SingleInstance:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+")
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ConfigError("another portal instance is already running on this data_dir") from exc


def main(argv: list[str] | None = None) -> int:
    try:
        cfg = load_config()
    except ConfigError as exc:
        print(f"Secure Share portal: {exc}", file=sys.stderr)
        return 2
    setup_logging(cfg.data_dir)
    try:
        SingleInstance(Path(cfg.data_dir) / "portal.lock").acquire()
        from .app import create_app
        app = create_app(cfg)
    except ConfigError as exc:
        log.error("refusing to start: %s", exc)
        return 2
    if "--allow-any-network" in (sys.argv[1:] if argv is None else argv):
        n = app.extensions["ssp"].networks.clear_from_server()
        print(f"{n} network(s) removed. Secure Share can be used from any address until new ones are approved.")
        return 0
    from waitress import serve
    log.info("Secure Share portal starting (%s) on %s:%s", cfg.environment, cfg.bind_host, cfg.port)
    serve(app, host=cfg.bind_host, port=cfg.port, ident="", threads=8,
          max_request_body_size=cfg.max_file_bytes * cfg.max_files_per_share + 1024 * 1024,
          connection_limit=cfg.connection_limit, channel_timeout=cfg.channel_timeout,
          trusted_proxy=None,
          # Kept so ProxyFix can read the visitor's address, and so the network check can tell a proxy is in front.
          # Without trusted_proxy_count nothing in them is ever believed.
          clear_untrusted_proxy_headers=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

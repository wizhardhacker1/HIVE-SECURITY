"""Shared launcher for every HIVE package.

Desktop, Linux, and RHEL do not set HMS_BIND_HOST, so they listen on
127.0.0.1. The container image and compose file set HMS_BIND_HOST=0.0.0.0
so a published port can reach the process. Do not change this default to
the container value.
"""
import os

import uvicorn

DEFAULT_BIND_HOST = "127.0.0.1"

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HMS_BIND_HOST", DEFAULT_BIND_HOST),
        port=int(os.getenv("HMS_PORT", "8765")),
        reload=False,
        log_level=os.getenv("HMS_LOG_LEVEL", "info"),
    )

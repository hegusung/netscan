"""Credential-safe Elasticsearch context for NetScan MCP clients."""

from __future__ import annotations

import base64
import configparser
import hashlib
import os
import shlex
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from utils.mcp_runtime import PROJECT_ROOT


def _read_config(config_path: Path | None = None) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(config_path or PROJECT_ROOT / "config.cfg")
    return parser


def _option(
    parser: configparser.ConfigParser, section: str, option: str, default: str
) -> str:
    return parser.get(section, option, fallback=default).strip()


def _bool_option(
    parser: configparser.ConfigParser, section: str, option: str, default: bool
) -> bool:
    value = _option(parser, section, option, str(default))
    return value.lower() in {"1", "true", "yes", "on"}


def _connection_status(
    url: str,
    username: str,
    password: str,
    *,
    timeout_seconds: float,
    verify_certificates: bool,
    ca_certs: str,
) -> dict[str, Any]:
    request = urllib.request.Request(url, method="GET")
    if username:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    started = time.monotonic()
    try:
        context = None
        if url.startswith("https://"):
            if verify_certificates:
                context = ssl.create_default_context(cafile=ca_certs or None)
            else:
                context = ssl._create_unverified_context()
        with urllib.request.urlopen(
            request, timeout=timeout_seconds, context=context
        ) as response:
            status = response.status
        return {
            "checked": True,
            "reachable": 200 <= status < 500,
            "http_status": status,
            "authenticated": 200 <= status < 400,
            "latency_ms": round((time.monotonic() - started) * 1000),
        }
    except urllib.error.HTTPError as exc:
        return {
            "checked": True,
            "reachable": True,
            "http_status": exc.code,
            "authenticated": exc.code not in (401, 403),
            "latency_ms": round((time.monotonic() - started) * 1000),
        }
    except (OSError, urllib.error.URLError) as exc:
        return {
            "checked": True,
            "reachable": False,
            "error": str(exc),
            "latency_ms": round((time.monotonic() - started) * 1000),
        }


def elasticsearch_context(
    *,
    check_connection: bool = False,
    timeout_seconds: float = 2.0,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Return analysis handoff metadata without returning authentication secrets."""
    path = config_path or PROJECT_ROOT / "config.cfg"
    parser = _read_config(path)
    enabled = _bool_option(parser, "Elasticsearch", "enabled", False)
    scheme = (
        "https"
        if _bool_option(parser, "Elasticsearch", "ssl", False)
        else "http"
    )
    host = _option(parser, "Elasticsearch", "host", "127.0.0.1")
    port = _option(parser, "Elasticsearch", "port", "9200")
    index = _option(parser, "Elasticsearch", "index", "pentest").lower()
    session = _option(parser, "Global", "session", "Unknown")
    mcp_url = (
        os.environ.get("NETSCAN_KIBANA_MCP_URL", "").strip()
        or os.environ.get("NETSCAN_ELASTIC_MCP_URL", "").strip()
        or _option(parser, "Elasticsearch", "mcp_url", "")
    )
    verify_certificates = _bool_option(
        parser, "Elasticsearch", "verify_certificates", False
    )
    ca_certs = _option(parser, "Elasticsearch", "ca_certs", "")
    context: dict[str, Any] = {
        "config_present": path.is_file(),
        "enabled": enabled,
        "endpoint": f"{scheme}://{host}:{port}",
        "index": index,
        "session": session,
        "file_storage_enabled": _bool_option(
            parser, "Elasticsearch", "enable_file_storage", False
        ),
        "credentials_configured": bool(
            _option(parser, "Elasticsearch", "username", "")
        ),
        "certificate_verification": {
            "enabled": verify_certificates,
            "ca_certs_configured": bool(ca_certs),
        },
        "connection": {"checked": False},
        "analysis_handoff": {
            "preferred_server": "Kibana Agent Builder MCP",
            "mcp_url": mcp_url or None,
            "required_scope": {"index": index, "session": session},
            "fallback_tools": ["netscan_es_search", "netscan_es_aggregate", "netscan_es_schema"],
            "schema_resource": "netscan://elasticsearch/schema",
            "instructions": (
                "Read netscan://elasticsearch/schema or call netscan_es_schema for NetScan "
                "document types and fields. "
                "The built-in search and aggregation tools use this configured index and "
                "require an exact session filter. If using another Elasticsearch or Kibana "
                "MCP, inspect its live index mapping and constrain every query to this exact "
                "session. Use a read-only identity."
            ),
        },
    }
    if check_connection:
        context["connection"] = _connection_status(
            context["endpoint"],
            _option(parser, "Elasticsearch", "username", ""),
            _option(parser, "Elasticsearch", "password", ""),
            timeout_seconds=timeout_seconds,
            verify_certificates=verify_certificates,
            ca_certs=ca_certs,
        )
    return context


def log_command_invocation(
    command: list[str] | tuple[str, ...],
    *,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Persist a command invocation using NetScan's standard ``tool`` document."""
    from elasticsearch import Elasticsearch

    from utils.db import es_mapping, redact_command_arguments
    from utils.mcp_runtime import MCPRuntimeError
    from utils.utils import normalize_path

    path = config_path or PROJECT_ROOT / "config.cfg"
    parser = _read_config(path)
    if not _bool_option(parser, "Elasticsearch", "enabled", False):
        return {"logged": False, "reason": "elasticsearch_disabled"}

    host = _option(parser, "Elasticsearch", "host", "127.0.0.1")
    port = _option(parser, "Elasticsearch", "port", "9200")
    scheme = (
        "https"
        if _bool_option(parser, "Elasticsearch", "ssl", False)
        else "http"
    )
    index = _option(parser, "Elasticsearch", "index", "pentest").lower()
    session = _option(parser, "Global", "session", "Unknown")
    verify_certificates = _bool_option(
        parser, "Elasticsearch", "verify_certificates", False
    )
    ca_certs = _option(parser, "Elasticsearch", "ca_certs", "")
    username = _option(parser, "Elasticsearch", "username", "")
    password = _option(parser, "Elasticsearch", "password", "")
    options: dict[str, Any] = {
        "max_retries": 5,
        "retry_on_timeout": True,
        "verify_certs": verify_certificates,
        "ssl_show_warn": verify_certificates,
    }
    if ca_certs:
        options["ca_certs"] = normalize_path(ca_certs)
    if username:
        options["basic_auth"] = (username, password)

    client = None
    try:
        client = Elasticsearch([f"{scheme}://{host}:{port}"], **options)
        if not client.ping():
            raise MCPRuntimeError("Elasticsearch is unreachable")
        if not client.indices.exists(index=index):
            client.indices.create(index=index, body=es_mapping, ignore=400)

        timestamp = int(time.time() * 1000)
        arguments = redact_command_arguments(command)
        document = {
            "doc_type": "tool",
            "tool": "run_command",
            "cmdline": "netscan run_command " + shlex.join(arguments),
            "@timestamp": timestamp,
            "session": session,
        }
        document_id = hashlib.sha256(
            f"ip_{session}_{timestamp}".encode("utf-8")
        ).hexdigest()
        client.index(index=index, id=document_id, document=document)
        return {"logged": True, "index": index, "session": session}
    except MCPRuntimeError:
        raise
    except Exception as exc:
        raise MCPRuntimeError(
            f"Unable to log command invocation to Elasticsearch ({type(exc).__name__})"
        ) from exc
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

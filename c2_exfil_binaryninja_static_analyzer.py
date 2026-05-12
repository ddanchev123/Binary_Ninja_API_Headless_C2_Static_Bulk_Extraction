#!/usr/bin/env python3
"""
Binary Ninja C2 and Exfiltration Static Analyzer

Static-only defensive triage for binaries. The analyzer never executes samples.
It uses Binary Ninja's headless API when available to collect BinaryView facts,
functions, imports, strings, string xrefs, API xrefs, and IL call operands. It
reports only two finding categories:

  1. c2_network_communications
  2. c2_data_exfiltration

The original ransomware/CWE dashboard has been repurposed into this narrower
tooling surface. CWE, ransomware, decryptor, Sidekick, and generic malware
capability scoring are intentionally absent.
"""

from __future__ import annotations

import base64
import csv
import datetime as dt
import faulthandler
import gc
import hashlib
import html
import importlib
import ipaddress
import json
import logging
import math
import multiprocessing
import os
import re
import sys
import threading
import traceback
import uuid
import zlib
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional


APP_NAME = "Binary Ninja C2 and Exfiltration Static Analyzer"
SCHEMA_VERSION = "binaryninja_c2_exfil_static_report_v1"
DEFAULT_OUTPUT_DIR = Path.cwd() / "c2_exfil_binaryninja_reports"
GUI_LOG_DIR = Path.cwd() / "c2_exfil_gui_logs"
GUI_LOG_FILE = Path(os.environ.get("C2_EXFIL_GUI_LOG_FILE") or (GUI_LOG_DIR / f"gui_console_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}.log"))
os.environ.setdefault("C2_EXFIL_GUI_LOG_FILE", str(GUI_LOG_FILE))
BINARYNINJA_LOAD_OPTIONS: dict[str, Any] = {
    # 0 disables these Binary Ninja analysis deferral limits for the current BinaryView load.
    "analysis.limits.maxFunctionSize": 0,
    "analysis.limits.maxFunctionAnalysisTime": 0,
    "analysis.limits.maxFunctionUpdateCount": 0,
    # Keep more IL around while this headless pass walks functions and call operands.
    "analysis.limits.cacheSize": 256,
    "analysis.limits.expressionValueComputeMaxDepth": 2048,
}

_ORIGINAL_STDOUT = sys.stdout
_ORIGINAL_STDERR = sys.stderr


class TeeTextStream:
    def __init__(self, original: Any, log_path: Path, stream_name: str) -> None:
        self.original = original
        self.log_path = log_path
        self.stream_name = stream_name

    def write(self, value: str) -> int:
        if not value:
            return 0
        try:
            self.original.write(value)
            self.original.flush()
        except Exception:
            pass
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8", errors="replace") as handle:
                handle.write(value)
        except Exception:
            pass
        return len(value)

    def flush(self) -> None:
        try:
            self.original.flush()
        except Exception:
            pass

    def isatty(self) -> bool:
        try:
            return bool(self.original.isatty())
        except Exception:
            return False


LOGGER = logging.getLogger("bn_c2_exfil_static")
LOGGER.setLevel(logging.DEBUG)
_handler = logging.StreamHandler(_ORIGINAL_STDOUT)
_handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(message)s", "%H:%M:%S"))
LOGGER.handlers.clear()
LOGGER.addHandler(_handler)
_FAULT_LOG_HANDLE: Optional[Any] = None
try:
    GUI_LOG_DIR.mkdir(parents=True, exist_ok=True)
    _file_handler = logging.FileHandler(GUI_LOG_FILE, encoding="utf-8")
    _file_handler.setLevel(logging.DEBUG)
    _file_handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(name)s %(message)s", "%Y-%m-%d %H:%M:%S"))
    LOGGER.addHandler(_file_handler)
    sys.stdout = TeeTextStream(_ORIGINAL_STDOUT, GUI_LOG_FILE, "stdout")
    sys.stderr = TeeTextStream(_ORIGINAL_STDERR, GUI_LOG_FILE, "stderr")
    _FAULT_LOG_HANDLE = GUI_LOG_FILE.open("a", encoding="utf-8", errors="replace")
    faulthandler.enable(file=_FAULT_LOG_HANDLE)
except Exception as _logging_exc:
    _ORIGINAL_STDERR.write(f"Failed to initialize GUI log file: {_logging_exc}\n")
LOGGER.propagate = False

_DLL_DIRECTORY_HANDLES: list[Any] = []
_BINARYNINJA_BOOTSTRAP_LOG: list[str] = []
WINDOW_REF: Optional[Any] = None


NETWORK_API_TERMS: dict[str, str] = {
    "InternetOpen": "WinINet session initialization",
    "InternetOpenUrl": "WinINet URL open",
    "InternetConnect": "WinINet remote host connection",
    "HttpOpenRequest": "WinINet HTTP request creation",
    "HttpAddRequestHeaders": "WinINet HTTP header mutation",
    "HttpSendRequest": "WinINet HTTP request send",
    "InternetReadFile": "WinINet response read",
    "InternetWriteFile": "WinINet request/body write",
    "InternetSetOption": "WinINet option setup",
    "WinHttpOpen": "WinHTTP session initialization",
    "WinHttpConnect": "WinHTTP remote host connection",
    "WinHttpOpenRequest": "WinHTTP request creation",
    "WinHttpAddRequestHeaders": "WinHTTP header mutation",
    "WinHttpSendRequest": "WinHTTP request send",
    "WinHttpReceiveResponse": "WinHTTP response receive",
    "WinHttpReadData": "WinHTTP response read",
    "WinHttpWriteData": "WinHTTP request/body write",
    "WinHttpSetOption": "WinHTTP option setup",
    "URLDownloadToFile": "URLMon download API",
    "URLOpenBlockingStream": "URLMon stream API",
    "WSAStartup": "Winsock initialization",
    "WSAConnect": "Winsock outbound connection",
    "WSASend": "Winsock send",
    "WSARecv": "Winsock receive",
    "socket": "socket creation",
    "connect": "socket outbound connection",
    "send": "socket send",
    "recv": "socket receive",
    "sendto": "UDP/socket send",
    "recvfrom": "UDP/socket receive",
    "gethostbyname": "DNS hostname lookup",
    "getaddrinfo": "DNS/address lookup",
    "DnsQuery": "Windows DNS query",
    "DnsQuery_A": "Windows DNS query",
    "DnsQuery_W": "Windows DNS query",
    "SSL_write": "OpenSSL TLS write",
    "SSL_read": "OpenSSL TLS read",
    "BIO_new_ssl_connect": "OpenSSL TLS connection",
    "BIO_write": "OpenSSL BIO write",
    "BIO_read": "OpenSSL BIO read",
    "curl_easy_setopt": "libcurl option setup",
    "curl_easy_perform": "libcurl request execution",
    "curl_easy_init": "libcurl session initialization",
    "HttpClient": ".NET or high-level HTTP client",
    "HttpWebRequest": ".NET HTTP request",
    "WebClient": ".NET web client",
    "WebRequest": ".NET web request",
    "UploadData": ".NET WebClient upload",
    "UploadFile": ".NET WebClient upload",
    "DownloadString": ".NET WebClient download",
    "NSURLSession": "Apple HTTP session",
    "CFHTTPMessage": "CoreFoundation HTTP message",
}

NETWORK_USER_AGENT_TERMS: dict[str, str] = {
    "User-Agent": "explicit HTTP User-Agent header",
    "Mozilla/": "browser-like User-Agent string",
    "Chrome/": "Chrome-like User-Agent string",
    "Firefox/": "Firefox-like User-Agent string",
    "MSIE ": "Internet Explorer-like User-Agent string",
    "Trident/": "Internet Explorer engine User-Agent string",
    "WinHTTP": "WinHTTP client marker",
    "curl/": "curl User-Agent string",
    "python-requests": "Python requests User-Agent marker",
    "Go-http-client": "Go net/http User-Agent marker",
}

C2_PATH_HINT_TERMS: dict[str, str] = {
    "/gate": "gate/check-in URI",
    "/panel": "operator panel URI",
    "/bot": "bot identifier/check-in URI",
    "/cmd": "command retrieval URI",
    "/command": "command retrieval URI",
    "/task": "tasking URI",
    "/tasks": "tasking URI",
    "/checkin": "beacon/check-in URI",
    "/beacon": "beacon URI",
    "/heartbeat": "heartbeat URI",
    "/ping": "beacon/ping URI",
    "/api/": "API endpoint URI",
    "/v1/": "versioned API URI",
    "/v2/": "versioned API URI",
    "/upload": "upload/exfiltration URI",
    "/download": "download or task payload URI",
    "/report": "host report URI",
    "/result": "task result URI",
    ".php": "PHP endpoint often used by panels",
    ".asp": "ASP endpoint",
    ".aspx": "ASP.NET endpoint",
}

C2_PROTOCOL_TERMS: dict[str, str] = {
    "beacon": "beaconing term",
    "checkin": "check-in term",
    "check-in": "check-in term",
    "heartbeat": "heartbeat term",
    "jitter": "sleep jitter term",
    "sleep": "sleep interval term",
    "poll": "polling term",
    "task": "tasking term",
    "command": "command term",
    "cmd": "command abbreviation",
    "botid": "bot identifier",
    "bot_id": "bot identifier",
    "client_id": "client identifier",
    "machine_guid": "host identifier",
    "campaign": "campaign identifier",
    "affiliate": "affiliate identifier",
    "nonce": "message nonce",
    "token": "token field",
    "session": "session field",
}

EXFIL_SOURCE_TERMS: dict[str, str] = {
    "FindFirstFile": "file enumeration",
    "FindNextFile": "file enumeration",
    "CreateFile": "file open",
    "ReadFile": "file read",
    "GetFileSize": "file size query",
    "GetLogicalDrives": "drive enumeration",
    "GetDriveType": "drive type query",
    "SHGetFolderPath": "special folder discovery",
    "KnownFolder": "known folder discovery",
    "Desktop": "user Desktop path",
    "Documents": "user Documents path",
    "Downloads": "user Downloads path",
    "AppData": "user AppData path",
    "LocalAppData": "user LocalAppData path",
    "Login Data": "Chromium credential database",
    "Cookies": "browser cookies database",
    "History": "browser history database",
    "wallet.dat": "cryptocurrency wallet file",
    "id_rsa": "SSH private key filename",
    "GetClipboardData": "clipboard capture",
    "OpenClipboard": "clipboard access",
    "BitBlt": "screen capture primitive",
    "GetDC": "screen capture/display context",
    "PrintWindow": "window capture primitive",
    "GetUserName": "user identity collection",
    "GetComputerName": "host identity collection",
    "GetAdaptersInfo": "network adapter inventory",
    "GetAdaptersAddresses": "network adapter inventory",
    "EnumProcesses": "process inventory",
    "CreateToolhelp32Snapshot": "process/module inventory",
    "RegOpenKey": "registry read",
    "RegQueryValue": "registry value read",
    "CredEnumerate": "Windows credential enumeration",
    "CredRead": "Windows credential read",
    "CryptUnprotectData": "DPAPI secret unwrap",
    "VaultEnumerateVaults": "Windows Vault enumeration",
    "VaultEnumerateItems": "Windows Vault item enumeration",
    "VaultGetItem": "Windows Vault item read",
    "NetUserEnum": "account enumeration",
    "NetShareEnum": "share enumeration",
    "WNetEnumResource": "network resource enumeration",
}

EXFIL_STAGING_TERMS: dict[str, str] = {
    "zip": "ZIP archive marker",
    ".zip": "ZIP archive extension",
    "PK\x03\x04": "ZIP magic marker",
    "gzip": "gzip compression marker",
    ".gz": "gzip extension",
    "deflate": "deflate compression marker",
    "compress": "compression marker",
    "archive": "archive staging marker",
    "tar": "tar archive marker",
    "7z": "7-Zip archive marker",
    "rar": "RAR archive marker",
    "zlib": "zlib compression",
    "deflateInit": "zlib deflate initialization",
    "compress2": "zlib compression API",
    "CryptBinaryToString": "base64/hex encoding API",
    "CryptStringToBinary": "base64/hex decoding API",
    "base64": "base64 encoding marker",
    "b64": "base64 abbreviation",
    "Content-Encoding": "HTTP content encoding",
    "multipart/form-data": "HTTP multipart upload body",
    "application/octet-stream": "binary upload content type",
    "Content-Disposition": "HTTP multipart content disposition",
    "filename=": "multipart file-name field",
}

EXFIL_UPLOAD_TERMS: dict[str, str] = {
    "POST": "HTTP upload method",
    "PUT": "HTTP upload/update method",
    "PATCH": "HTTP update method",
    "HttpSendRequest": "WinINet request send",
    "InternetWriteFile": "WinINet request/body write",
    "WinHttpSendRequest": "WinHTTP request send",
    "WinHttpWriteData": "WinHTTP request/body write",
    "send": "socket send",
    "sendto": "socket sendto",
    "WSASend": "Winsock send",
    "SSL_write": "OpenSSL TLS write",
    "BIO_write": "OpenSSL BIO write",
    "curl_easy_perform": "libcurl request execution",
    "UploadData": ".NET data upload",
    "UploadFile": ".NET file upload",
    "ftp": "FTP protocol marker",
    "STOR": "FTP upload command",
    "smtp": "SMTP protocol marker",
    "DATA": "SMTP DATA command",
    "DnsQuery": "DNS query API",
    "TXT": "DNS TXT record marker",
}

CLOUD_EXFIL_ENDPOINT_TERMS: dict[str, str] = {
    "discord.com/api/webhooks": "Discord webhook endpoint",
    "api.telegram.org/bot": "Telegram bot API endpoint",
    "hooks.slack.com/services": "Slack webhook endpoint",
    "pastebin.com/api": "Pastebin API endpoint",
    "transfer.sh": "public file transfer endpoint",
    "file.io": "public file transfer endpoint",
    "anonfiles": "anonymous file host marker",
    "dropboxapi.com": "Dropbox API endpoint",
    "content.dropboxapi.com": "Dropbox content endpoint",
    "googleapis.com/upload": "Google API upload endpoint",
    "graph.microsoft.com": "Microsoft Graph endpoint",
    "s3.amazonaws.com": "Amazon S3 endpoint",
    ".blob.core.windows.net": "Azure Blob endpoint",
}

TLS_BYPASS_TERMS: dict[str, str] = {
    "ServerCertificateValidationCallback": ".NET custom certificate validation callback",
    "RemoteCertificateValidationCallback": ".NET TLS certificate validation callback",
    "ServicePointManager.ServerCertificateValidationCallback": ".NET global certificate validation override",
    "AcceptAnyServerCertificate": "accept-any server certificate callback",
    "DangerousAcceptAnyServerCertificateValidator": ".NET accept-any certificate validator",
    "validateCertificate=false": "certificate validation disabled setting",
    "verify=false": "verification disabled setting",
    "ssl_verify_none": "SSL verification disabled marker",
    "CERT_NONE": "no-certificate-validation marker",
    "IGNORE_CERT": "certificate error ignore marker",
    "SECURITY_FLAG_IGNORE": "WinINet/WinHTTP certificate ignore flag",
}

PROXY_OR_TOR_TERMS: dict[str, str] = {
    ".onion": "Tor onion service",
    "SOCKS": "SOCKS proxy marker",
    "socks5": "SOCKS5 marker",
    "Tor": "Tor marker",
    "Proxy-Authorization": "proxy authentication header",
    "Proxy-Connection": "proxy connection header",
    "HTTP_PROXY": "HTTP proxy environment/string marker",
    "HTTPS_PROXY": "HTTPS proxy environment/string marker",
    "INTERNET_OPTION_PROXY": "WinINet proxy option",
    "WINHTTP_OPTION_PROXY": "WinHTTP proxy option",
}

SUSPICIOUS_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    81: "alternate HTTP",
    82: "alternate HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    444: "alternate HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP submission",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS proxy",
    1443: "alternate TLS",
    2222: "alternate SSH",
    4443: "alternate HTTPS",
    5000: "common development/API port",
    8000: "alternate HTTP",
    8080: "proxy/alternate HTTP",
    8443: "alternate HTTPS",
    9050: "Tor SOCKS",
    9051: "Tor control",
}

BENIGN_DOMAIN_ENDINGS = (
    ".microsoft.com",
    ".windows.com",
    ".digicert.com",
    ".verisign.com",
    ".symantec.com",
    ".globalsign.com",
    ".mozilla.org",
    ".w3.org",
)


@dataclass
class AnalysisOptions:
    recursive: bool = True
    min_string_length: int = 5
    max_strings: int = 7000
    max_file_mb: int = 512
    max_functions: int = 400
    max_function_chars: int = 12000
    allow_byte_fallback: bool = True
    enable_deep_il: bool = False
    write_individual_reports: bool = True
    write_aggregate_report: bool = True
    write_csv: bool = True
    write_html: bool = True
    output_dir: Path = field(default_factory=lambda: DEFAULT_OUTPUT_DIR)
    extensions: tuple[str, ...] = (".exe", ".dll", ".sys", ".scr", ".ocx", ".bin", ".so", ".dylib")


def analysis_options_to_payload(options: AnalysisOptions) -> dict[str, Any]:
    payload = asdict(options)
    payload["output_dir"] = str(options.output_dir)
    payload["extensions"] = list(options.extensions)
    return payload


def analysis_options_from_payload(payload: dict[str, Any]) -> AnalysisOptions:
    data = dict(payload)
    data["output_dir"] = Path(data.get("output_dir") or DEFAULT_OUTPUT_DIR)
    data["extensions"] = tuple(data.get("extensions") or ())
    return AnalysisOptions(**data)


def now_stamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._") or "sample"


def truncate(value: Any, limit: int = 240) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def compact_traceback(exc: BaseException, limit: int = 6000) -> str:
    return truncate("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)), limit)


def log_unhandled_exception(exc_type: type[BaseException], exc: BaseException, tb: Any) -> None:
    message = "".join(traceback.format_exception(exc_type, exc, tb))
    LOGGER.critical("Unhandled exception:\n%s", message)
    window = WINDOW_REF
    if window is not None:
        try:
            window.show_fatal_exception(message)
        except Exception:
            LOGGER.debug("Failed to show GUI exception dialog", exc_info=True)


def install_global_exception_logging() -> None:
    def excepthook(exc_type: type[BaseException], exc: BaseException, tb: Any) -> None:
        log_unhandled_exception(exc_type, exc, tb)

    def thread_excepthook(args: Any) -> None:
        log_unhandled_exception(args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = excepthook
    if hasattr(threading, "excepthook"):
        threading.excepthook = thread_excepthook


def json_save(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=False), encoding="utf-8")


def file_hashes(path: Path, chunk_size: int = 1024 * 1024) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def read_limited_bytes(path: Path, max_mb: int) -> tuple[bytes, bool]:
    limit = max(1, max_mb) * 1024 * 1024
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    return data[:limit], len(data) > limit


def extract_ascii_strings(data: bytes, min_length: int, max_strings: int) -> list[str]:
    pattern = rb"[\x20-\x7e]{" + str(max(3, min_length)).encode() + rb",}"
    strings: list[str] = []
    for match in re.finditer(pattern, data):
        try:
            strings.append(match.group(0).decode("utf-8", errors="ignore"))
        except Exception:
            continue
        if len(strings) >= max_strings:
            break
    return strings


def extract_utf16le_strings(data: bytes, min_length: int, max_strings: int) -> list[str]:
    pattern = rb"(?:[\x20-\x7e]\x00){" + str(max(3, min_length)).encode() + rb",}"
    strings: list[str] = []
    for match in re.finditer(pattern, data):
        try:
            strings.append(match.group(0).decode("utf-16le", errors="ignore"))
        except Exception:
            continue
        if len(strings) >= max_strings:
            break
    return strings


def parse_pe_sections(data: bytes) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return sections
    try:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if pe_offset <= 0 or pe_offset + 0x18 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return sections
        number_of_sections = int.from_bytes(data[pe_offset + 6 : pe_offset + 8], "little")
        optional_header_size = int.from_bytes(data[pe_offset + 20 : pe_offset + 22], "little")
        section_table = pe_offset + 24 + optional_header_size
        for index in range(min(number_of_sections, 96)):
            off = section_table + index * 40
            if off + 40 > len(data):
                break
            raw_name = data[off : off + 8].split(b"\x00", 1)[0]
            name = raw_name.decode("ascii", errors="ignore") or f"section_{index}"
            virtual_size = int.from_bytes(data[off + 8 : off + 12], "little")
            virtual_address = int.from_bytes(data[off + 12 : off + 16], "little")
            raw_size = int.from_bytes(data[off + 16 : off + 20], "little")
            raw_pointer = int.from_bytes(data[off + 20 : off + 24], "little")
            section_bytes = data[raw_pointer : raw_pointer + raw_size] if raw_pointer < len(data) else b""
            sections.append(
                {
                    "name": name,
                    "virtual_address": hex(virtual_address),
                    "virtual_size": virtual_size,
                    "raw_pointer": raw_pointer,
                    "raw_size": raw_size,
                    "entropy": round(shannon_entropy(section_bytes), 3),
                }
            )
    except Exception:
        return sections
    return sections


def bootstrap_binaryninja_api_paths() -> None:
    if _BINARYNINJA_BOOTSTRAP_LOG:
        return
    candidate_roots: list[Path] = []
    for name in ("BINARYNINJA_INSTALL_DIR", "BN_INSTALL_DIR", "BINARY_NINJA_PATH", "BINARYNINJADIR"):
        value = os.environ.get(name)
        if value:
            candidate_roots.append(Path(value))
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app_data = os.environ.get("LOCALAPPDATA")
    candidate_roots.extend(
        [
            Path(program_files) / "Vector35" / "BinaryNinja",
            Path(program_files_x86) / "Vector35" / "BinaryNinja",
            Path(sys.executable).resolve().parent,
            Path(sys.executable).resolve().parent.parent,
        ]
    )
    if local_app_data:
        candidate_roots.append(Path(local_app_data) / "Vector35" / "BinaryNinja")
    seen: set[Path] = set()
    for root in candidate_roots:
        try:
            root = root.expanduser().resolve()
        except Exception:
            continue
        if root in seen:
            continue
        seen.add(root)
        package_root = root / "python"
        package_init = package_root / "binaryninja" / "__init__.py"
        core_dll = root / "binaryninjacore.dll"
        if not package_init.exists():
            _BINARYNINJA_BOOTSTRAP_LOG.append(f"{root}: no python/binaryninja package")
            continue
        if hasattr(os, "add_dll_directory") and core_dll.exists():
            try:
                _DLL_DIRECTORY_HANDLES.append(os.add_dll_directory(str(root)))
                _BINARYNINJA_BOOTSTRAP_LOG.append(f"{root}: added DLL directory")
            except Exception as exc:
                _BINARYNINJA_BOOTSTRAP_LOG.append(f"{root}: failed DLL directory add: {exc}")
        package_root_text = str(package_root)
        if package_root_text not in sys.path:
            sys.path.insert(0, package_root_text)
            _BINARYNINJA_BOOTSTRAP_LOG.append(f"{root}: added {package_root_text}")


def patch_binaryninja_destructors() -> None:
    """Suppress noisy Binary Ninja wrapper deallocator errors for partial objects.

    Some Binary Ninja Python builds can create partially initialized IL/basic
    block wrappers while rendering IL in headless scripts. Their __del__ methods
    assume a ``handle`` attribute exists and Python prints an "Exception ignored"
    traceback during garbage collection if it does not. This keeps normal cleanup
    intact for valid objects and skips only wrappers without a handle.
    """
    candidates: dict[str, dict[str, tuple[str, ...]]] = {
        "binaryninja.highlevelil": {"HighLevelILFunction": ("handle",)},
        "binaryninja.mediumlevelil": {"MediumLevelILFunction": ("handle",)},
        "binaryninja.lowlevelil": {"LowLevelILFunction": ("handle",)},
        "binaryninja.basicblock": {"BasicBlock": ("handle",)},
        "binaryninja.function": {
            "BasicBlockList": ("_blocks", "_count"),
            "LowLevelILBasicBlockList": ("_blocks", "_count"),
            "MediumLevelILBasicBlockList": ("_blocks", "_count"),
            "HighLevelILBasicBlockList": ("_blocks", "_count"),
        },
    }
    for module_name, class_requirements in candidates.items():
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:
            LOGGER.debug("Could not import %s for destructor patching: %s", module_name, exc)
            continue
        for class_name, required_attrs in class_requirements.items():
            cls = getattr(module, class_name, None)
            original = getattr(cls, "__del__", None)
            if cls is None or not callable(original) or getattr(cls, "_c2_exfil_safe_del", False):
                continue

            def safe_del(
                self: Any,
                _original: Callable[[Any], None] = original,
                _label: str = f"{module_name}.{class_name}",
                _required_attrs: tuple[str, ...] = required_attrs,
            ) -> None:
                if any(not hasattr(self, attr) for attr in _required_attrs):
                    return
                try:
                    _original(self)
                except Exception as exc:
                    LOGGER.debug("Suppressed Binary Ninja destructor exception for %s: %s", _label, exc)

            setattr(cls, "__del__", safe_del)
            setattr(cls, "_c2_exfil_safe_del", True)


def configure_binaryninja_headless(module: Any) -> dict[str, Any]:
    applied: dict[str, Any] = {"load_options": dict(BINARYNINJA_LOAD_OPTIONS), "default_log_disabled": False}
    disable_default_log = getattr(module, "disable_default_log", None)
    if callable(disable_default_log):
        try:
            disable_default_log()
            applied["default_log_disabled"] = True
        except Exception as exc:
            applied["default_log_disable_error"] = str(exc)
    return applied


def try_import_binaryninja() -> tuple[Optional[Any], Optional[str]]:
    bootstrap_binaryninja_api_paths()
    try:
        module = importlib.import_module("binaryninja")
        patch_binaryninja_destructors()
        configure_binaryninja_headless(module)
        return module, None
    except Exception as exc:
        detail = [f"Import failed: {exc}"]
        if _BINARYNINJA_BOOTSTRAP_LOG:
            detail.append("Bootstrap attempts:")
            detail.extend(f"  - {line}" for line in _BINARYNINJA_BOOTSTRAP_LOG)
        detail.append('Install API with: python "C:\\Program Files\\Vector35\\BinaryNinja\\scripts\\install_api.py"')
        return None, "\n".join(detail)


def is_binaryninja_license_error(value: Any) -> bool:
    text = str(value).lower()
    return "license" in text and ("not valid" in text or "headless" in text or "expired" in text)


def binaryninja_license_help() -> str:
    return (
        "Binary Ninja refused headless analysis. Verify your license supports external Python/headless use, "
        "then run Binary Ninja's scripts/install_api.py for this interpreter."
    )


def address_to_hex(value: Any) -> str:
    try:
        if value is None or value == "":
            return ""
        return hex(int(value))
    except Exception:
        return str(value) if value is not None else ""


def binaryninja_function_label(func: Any) -> str:
    try:
        start = int(getattr(func, "start", 0) or 0)
        name = getattr(func, "name", "") or f"sub_{start:x}"
        return f"{name} @ {start:#x}"
    except Exception:
        return str(func)


def function_label_name(label: str) -> str:
    return str(label).split(" @ ", 1)[0]


def binaryninja_function_label_at(bv: Any, address: int) -> str:
    try:
        funcs = bv.get_functions_containing(address)
        if funcs:
            return binaryninja_function_label(funcs[0])
    except Exception:
        pass
    return ""


def binaryninja_code_refs(bv: Any, address: int, limit: int = 12) -> list[dict[str, Any]]:
    refs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    try:
        code_refs = bv.get_code_refs(address) or []
    except Exception:
        code_refs = []
    for ref in code_refs:
        ref_addr = getattr(ref, "address", None)
        if ref_addr is None:
            try:
                ref_addr = int(ref)
            except Exception:
                ref_addr = None
        label = binaryninja_function_label_at(bv, int(ref_addr)) if ref_addr is not None else ""
        key = (address_to_hex(ref_addr), label)
        if key in seen:
            continue
        seen.add(key)
        refs.append({"address": address_to_hex(ref_addr), "function": label})
        if len(refs) >= limit:
            break
    return refs


def binaryninja_imports(bv: Any) -> list[str]:
    names: set[str] = set()
    try:
        for symbol in bv.get_symbols():
            symbol_type = str(getattr(symbol, "type", ""))
            if "Import" in symbol_type or "Imported" in symbol_type:
                name = getattr(symbol, "full_name", None) or getattr(symbol, "name", None)
                if name:
                    names.add(str(name))
    except Exception as exc:
        LOGGER.debug("Failed to enumerate Binary Ninja symbols/imports: %s", exc)
    return sorted(names, key=str.lower)


def binaryninja_string_records(bv: Any, limit: int = 7000) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        strings = list(getattr(bv, "strings", []) or [])
    except Exception as exc:
        LOGGER.debug("Failed to enumerate Binary Ninja strings: %s", exc)
        return records
    for item in strings[:limit]:
        try:
            value = getattr(item, "value", None)
            if value is None:
                value = str(item)
            if not value:
                continue
            address = getattr(item, "start", None)
            if address is None:
                address = getattr(item, "address", None)
            length = getattr(item, "length", None)
            refs = binaryninja_code_refs(bv, int(address), limit=12) if address is not None else []
            records.append(
                {
                    "value": str(value),
                    "preview": truncate(value, 240),
                    "address": address_to_hex(address),
                    "length": int(length) if isinstance(length, int) else length,
                    "xrefs": refs,
                    "xref_count": len(refs),
                }
            )
        except Exception as exc:
            LOGGER.debug("Failed to process string record: %s", exc)
    return records


def symbol_matches_api_term(symbol_name: str, term: str) -> bool:
    lower_name = symbol_name.lower()
    lower_term = term.lower()
    short_terms = {"send", "recv", "socket", "connect", "accept", "bind", "listen", "read", "write"}
    if lower_term in short_terms:
        base = lower_name.split("!")[-1].split(".")[-1]
        base = re.sub(r"@[0-9]+$", "", base).strip("_")
        stripped = base[:-1] if base.endswith(("a", "w")) else base
        return base == lower_term or stripped == lower_term
    return lower_term in lower_name


def all_api_terms() -> list[str]:
    terms: set[str] = set()
    for source in (
        NETWORK_API_TERMS,
        EXFIL_SOURCE_TERMS,
        EXFIL_STAGING_TERMS,
        EXFIL_UPLOAD_TERMS,
        TLS_BYPASS_TERMS,
        PROXY_OR_TOR_TERMS,
    ):
        terms.update(source.keys())
    return sorted(terms, key=str.lower)


def binaryninja_api_xrefs(bv: Any, api_terms: list[str], limit_per_api: int = 18, max_results: int = 1200) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not api_terms:
        return results
    try:
        symbols = list(bv.get_symbols() or [])
    except Exception as exc:
        LOGGER.debug("Failed to enumerate symbols for API xrefs: %s", exc)
        return results
    seen: set[tuple[str, str, str]] = set()
    for symbol in symbols:
        try:
            name = str(getattr(symbol, "full_name", None) or getattr(symbol, "name", "") or "")
            if not name:
                continue
            matched = next((term for term in api_terms if symbol_matches_api_term(name, term)), "")
            if not matched:
                continue
            address = getattr(symbol, "address", None)
            refs = binaryninja_code_refs(bv, int(address), limit=limit_per_api) if address is not None else []
            key = (matched, name, address_to_hex(address))
            if key in seen:
                continue
            seen.add(key)
            results.append(
                {
                    "api": matched,
                    "symbol": name,
                    "symbol_type": str(getattr(symbol, "type", "")),
                    "address": address_to_hex(address),
                    "ref_count": len(refs),
                    "refs": refs,
                    "roles": classify_terms([matched]),
                    "explanation": "Binary Ninja found this symbol/import and code references to it." if refs else "Binary Ninja found this symbol/import; no code references were returned.",
                }
            )
            if len(results) >= max_results:
                break
        except Exception as exc:
            LOGGER.debug("Failed to process API xref symbol: %s", exc)
    return results


def function_text(func: Any, max_chars: int) -> str:
    chunks: list[str] = []
    try:
        func_name = str(getattr(func, "name", "") or "")
        func_start = address_to_hex(getattr(func, "start", ""))
        if func_name or func_start:
            chunks.append(f"function {func_name} {func_start}".strip())
    except Exception:
        pass

    for attr in ("hlil", "mlil", "llil"):
        try:
            il_obj = getattr(func, attr, None)
            if il_obj is not None:
                chunks.append(str(il_obj))
        except Exception:
            pass
        if sum(len(chunk) for chunk in chunks) >= max_chars:
            break

    # Do not iterate func.basic_blocks here. Some malformed or oversized samples
    # can trigger a Binary Ninja native access violation in BNGetBasicBlockEnd,
    # which bypasses Python exception handling and closes the GUI.
    return "\n".join(chunk for chunk in chunks if chunk)[:max_chars]


def il_instruction_items(il_obj: Any, limit: int = 2500) -> list[Any]:
    items: list[Any] = []
    if il_obj is None:
        return items
    for attr in ("instructions", "ssa_form"):
        try:
            candidate = getattr(il_obj, attr, None)
            if candidate is None or candidate is il_obj:
                continue
            if attr == "ssa_form":
                items.extend(il_instruction_items(candidate, limit=limit - len(items)))
            else:
                items.extend(list(candidate or [])[: max(0, limit - len(items))])
        except Exception:
            pass
        if len(items) >= limit:
            return items[:limit]
    if not items:
        try:
            items.extend(list(il_obj or [])[:limit])
        except Exception:
            pass
    return items[:limit]


def il_operand_text(value: Any, depth: int = 0) -> str:
    if value is None:
        return ""
    if depth > 2:
        return truncate(value, 180)
    parts = [truncate(value, 260)]
    try:
        possible = getattr(value, "possible_values", None)
    except Exception:
        possible = None
    if possible is not None:
        parts.append("possible_values=" + truncate(possible, 260))
    for attr in ("constant", "value", "src", "dest", "address", "var"):
        try:
            attr_value = getattr(value, attr, None)
        except Exception:
            attr_value = None
        if attr_value is None:
            continue
        if isinstance(attr_value, (str, int, float, bool)):
            parts.append(f"{attr}={attr_value}")
        else:
            parts.append(f"{attr}={il_operand_text(attr_value, depth + 1)}")
    return truncate(" | ".join(dict.fromkeys(part for part in parts if part)), 800)


def refs_for_string_value(value: str, string_records: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    if not value:
        return []
    needle = value.lower()
    refs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for record in string_records:
        record_value = str(record.get("value", ""))
        if not record_value:
            continue
        hay = record_value.lower()
        if needle not in hay and hay not in needle:
            continue
        if record.get("address"):
            key = (str(record.get("address")), "string")
            if key not in seen:
                seen.add(key)
                refs.append(
                    {
                        "address": record.get("address", ""),
                        "function": "string literal",
                        "string_preview": record.get("preview", truncate(record_value, 140)),
                    }
                )
        for ref in record.get("xrefs", []) or []:
            key = (str(ref.get("address", "")), str(ref.get("function", "")))
            if key in seen:
                continue
            seen.add(key)
            refs.append(
                {
                    "address": ref.get("address", ""),
                    "function": ref.get("function", ""),
                    "string_preview": record.get("preview", truncate(record_value, 140)),
                }
            )
            if len(refs) >= limit:
                return refs
    return refs[:limit]


def collect_term_hits(text: str, terms: dict[str, str]) -> list[dict[str, str]]:
    lowered = text.lower()
    hits: list[dict[str, str]] = []
    for term, description in terms.items():
        if term.lower() in lowered:
            hits.append({"term": term, "description": description})
    return hits


def classify_terms(terms: list[str]) -> list[str]:
    text = "\n".join(terms).lower()
    roles: set[str] = set()
    if any(term.lower() in text for term in NETWORK_API_TERMS):
        roles.add("network")
    if any(term.lower() in text for term in EXFIL_SOURCE_TERMS):
        roles.add("exfil_source")
    if any(term.lower() in text for term in EXFIL_STAGING_TERMS):
        roles.add("exfil_staging")
    if any(term.lower() in text for term in EXFIL_UPLOAD_TERMS):
        roles.add("exfil_upload")
    if any(term.lower() in text for term in TLS_BYPASS_TERMS):
        roles.add("tls_bypass")
    if any(term.lower() in text for term in PROXY_OR_TOR_TERMS):
        roles.add("proxy_or_tor")
    if any(term.lower() in text for term in C2_PROTOCOL_TERMS):
        roles.add("c2_protocol")
    return sorted(roles)


def classify_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    return "public"


def looks_like_dga_domain(domain: str) -> bool:
    labels = domain.lower().split(".")
    if not labels:
        return False
    primary = labels[0]
    if len(primary) < 12:
        return False
    vowels = sum(1 for char in primary if char in "aeiou")
    digits = sum(1 for char in primary if char.isdigit())
    unique_ratio = len(set(primary)) / max(1, len(primary))
    return vowels / len(primary) < 0.25 or digits >= 4 or unique_ratio > 0.75


def extract_url_host_port(url: str) -> tuple[str, Optional[int], str, str]:
    match = re.match(r"(?i)^([a-z][a-z0-9+.-]*)://([^/\s:]+)(?::(\d{1,5}))?([^\s]*)", url)
    if not match:
        return "", None, "", ""
    scheme = match.group(1).lower()
    host = match.group(2).lower().rstrip(".")
    port = int(match.group(3)) if match.group(3) else None
    path = match.group(4) or ""
    return host, port, path, scheme


def add_unique_indicator(
    rows: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    indicator_type: str,
    indicator: str,
    risk: str,
    confidence: float,
    source: str,
    explanation: str,
    xrefs: Optional[list[dict[str, Any]]] = None,
    details: Optional[dict[str, Any]] = None,
) -> None:
    key = (indicator_type, indicator.lower())
    if key in seen:
        return
    seen.add(key)
    rows.append(
        {
            "type": indicator_type,
            "indicator": indicator,
            "risk": risk,
            "confidence": round(min(0.99, max(0.0, confidence)), 2),
            "source": truncate(source, 700),
            "explanation": explanation,
            "xrefs": xrefs or [],
            "details": details or {},
        }
    )


def try_base64_decode_text(value: str) -> list[str]:
    candidates: list[str] = []
    tokens = re.findall(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", value)
    for token in tokens[:80]:
        if len(token) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(token, validate=True)
        except Exception:
            continue
        if len(decoded) < 6:
            continue
        printable = sum(1 for byte in decoded if 32 <= byte <= 126 or byte in (9, 10, 13)) / max(1, len(decoded))
        if printable >= 0.75:
            text = decoded.decode("utf-8", errors="ignore")
            if text and text not in candidates:
                candidates.append(text)
    return candidates


def try_zlib_decode_text(value: str) -> list[str]:
    outputs: list[str] = []
    for decoded in try_base64_decode_text(value):
        raw = decoded.encode("latin1", errors="ignore")
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS | 16):
            try:
                text = zlib.decompress(raw, wbits).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if text and text not in outputs:
                outputs.append(text)
    return outputs


def expand_decoded_strings(strings: list[str], max_added: int = 400) -> list[str]:
    expanded = list(strings)
    added = 0
    for value in strings[:2000]:
        for decoded in try_base64_decode_text(value) + try_zlib_decode_text(value):
            if decoded not in expanded:
                expanded.append(decoded)
                added += 1
                if added >= max_added:
                    return expanded
    return expanded


def extract_network_indicators(
    strings: list[str],
    imports: list[str],
    string_records: Optional[list[dict[str, Any]]] = None,
    api_xrefs: Optional[list[dict[str, Any]]] = None,
    function_evidence: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    string_records = string_records or []
    api_xrefs = api_xrefs or []
    function_evidence = function_evidence or []
    searchable = expand_decoded_strings(strings + imports + [fn.get("snippet", "") for fn in function_evidence])
    text = "\n".join(searchable)
    rows_by_type: dict[str, list[dict[str, Any]]] = {
        "urls": [],
        "domains": [],
        "ips": [],
        "ports": [],
        "user_agents": [],
        "uri_paths": [],
        "http_methods": [],
        "http_headers": [],
        "dns_markers": [],
        "network_api_refs": [],
        "transport_markers": [],
    }
    seen: set[tuple[str, str]] = set()

    url_pattern = re.compile(r"(?i)\b(?:https?|ftp|sftp|ws|wss|tcp|udp)://[^\s\"'<>()\[\]{}]{3,320}")
    domain_pattern = re.compile(
        r"(?i)(?<![A-Za-z0-9_@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|info|biz|ru|cn|xyz|top|pw|cc|ws|su|onion|io|co|me|site|online|tech|live|club|tk|ml|ga|cf|uk|de|fr|br|in|jp|kr|au|ca|us|eu|nl|pl|ua|ir|tr|dev|app|cloud|store|shop)(?![A-Za-z0-9_-])"
    )
    ipv4_pattern = re.compile(r"(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?!\d)")
    port_pattern = re.compile(r"(?i)(?:port\s*[=:]\s*|listen(?:ing)?\s+on\s+|connect\s+to\s+|:)([1-9][0-9]{1,4})\b")
    uri_pattern = re.compile(r"(?i)(?<![A-Za-z0-9])/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{2,220}")
    method_path_pattern = re.compile(r"(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\s+(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{1,220})")
    header_pattern = re.compile(r"(?i)\b(?:Host|Cookie|Authorization|X-[A-Za-z0-9-]+|Content-Type|Accept|Referer|Origin|User-Agent|Content-Disposition|Transfer-Encoding):\s*[^\r\n\x00]{0,220}")
    long_dns_label_pattern = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?:[a-z2-7]{28,}|[a-f0-9]{32,})\.(?:[a-z0-9-]+\.)+[a-z]{2,}(?![A-Za-z0-9_-])")

    for match in url_pattern.finditer(text):
        url = match.group(0).rstrip(".,;)'\"")
        host, port, path, scheme = extract_url_host_port(url)
        refs = refs_for_string_value(url, string_records) or refs_for_string_value(host, string_records)
        risk = "medium"
        confidence = 0.62
        reasons: list[str] = []
        if scheme in {"http", "ftp", "ws", "tcp", "udp"}:
            risk = "high"
            confidence = max(confidence, 0.74)
            reasons.append("cleartext or raw transport")
        if host:
            ip_class = classify_ip(host)
            if ip_class == "public":
                risk = "high"
                confidence = max(confidence, 0.76)
                reasons.append("public raw IP host")
            elif host.endswith(".onion"):
                risk = "high"
                confidence = max(confidence, 0.82)
                reasons.append("Tor onion service")
            elif looks_like_dga_domain(host):
                confidence = max(confidence, 0.7)
                reasons.append("DGA-like hostname")
            elif any(host.endswith(ending) for ending in BENIGN_DOMAIN_ENDINGS):
                confidence = min(confidence, 0.42)
                reasons.append("common benign infrastructure suffix")
        if any(term in path.lower() for term in C2_PATH_HINT_TERMS):
            risk = "high"
            confidence = max(confidence, 0.78)
            reasons.append("C2-like URI path")
        if any(term.lower() in url.lower() for term in CLOUD_EXFIL_ENDPOINT_TERMS):
            risk = "high"
            confidence = max(confidence, 0.8)
            reasons.append("cloud/webhook upload endpoint")
        explanation = "Static URL endpoint indicator"
        if reasons:
            explanation += ": " + ", ".join(reasons)
        add_unique_indicator(rows_by_type["urls"], seen, "url", url, risk, confidence, url, explanation, refs, {"host": host, "port": port, "path": path, "scheme": scheme})

    url_hosts = {extract_url_host_port(row["indicator"])[0] for row in rows_by_type["urls"]}
    for match in domain_pattern.finditer(text):
        domain = match.group(0).lower().rstrip(".")
        if domain in url_hosts:
            continue
        if any(domain.endswith(ext) for ext in (".dll", ".exe", ".pdb", ".manifest", ".config")):
            continue
        refs = refs_for_string_value(domain, string_records)
        risk = "medium" if domain.endswith(".onion") or looks_like_dga_domain(domain) else "low"
        confidence = 0.72 if domain.endswith(".onion") else 0.56 if looks_like_dga_domain(domain) else 0.38
        explanation = "Domain string found in the binary."
        if any(domain.endswith(ending) for ending in BENIGN_DOMAIN_ENDINGS):
            confidence = min(confidence, 0.28)
            explanation += " This suffix is common in benign certificate or OS components; inspect xrefs before treating it as C2."
        if any(term.lower() in domain for term in CLOUD_EXFIL_ENDPOINT_TERMS):
            risk = "high"
            confidence = max(confidence, 0.75)
            explanation = "Cloud/webhook-capable domain found; this can be used for exfiltration or C2 relay."
        add_unique_indicator(rows_by_type["domains"], seen, "domain", domain, risk, confidence, domain, explanation, refs, {"dga_like": looks_like_dga_domain(domain)})

    for match in ipv4_pattern.finditer(text):
        ip = match.group(0)
        ip_class = classify_ip(ip)
        if ip_class == "invalid":
            continue
        refs = refs_for_string_value(ip, string_records)
        risk = "high" if ip_class == "public" else "low"
        confidence = 0.68 if ip_class == "public" else 0.3
        explanation = f"{ip_class.title()} IPv4 address string found."
        if ip_class == "public":
            explanation += " Public raw IP endpoints are high-value C2 triage leads."
        add_unique_indicator(rows_by_type["ips"], seen, "ip", ip, risk, confidence, ip, explanation, refs, {"classification": ip_class})

    url_ports = {row.get("details", {}).get("port") for row in rows_by_type["urls"] if row.get("details", {}).get("port")}
    for match in port_pattern.finditer(text):
        try:
            port = int(match.group(1))
        except ValueError:
            continue
        if not (0 < port <= 65535):
            continue
        context = text[max(0, match.start() - 90) : min(len(text), match.end() + 90)]
        if port in {10, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192} and "port" not in context.lower():
            continue
        service = SUSPICIOUS_PORTS.get(port, "")
        risk = "medium" if port in SUSPICIOUS_PORTS or port in url_ports else "low"
        confidence = 0.48 if risk == "medium" else 0.22
        add_unique_indicator(rows_by_type["ports"], seen, "port", str(port), risk, confidence, context, f"Port-like value found{f' ({service})' if service else ''}; confirm it is used as a network port.", [], {"service": service})

    for term, description in NETWORK_USER_AGENT_TERMS.items():
        for value in searchable:
            if term.lower() in value.lower():
                refs = refs_for_string_value(value, string_records)
                add_unique_indicator(rows_by_type["user_agents"], seen, "user-agent", truncate(value, 240), "medium", 0.5, value, f"{description}; User-Agent values can identify C2 client behavior.", refs)
                break

    for match in uri_pattern.finditer(text):
        uri = match.group(0).rstrip(".,;)'\"")
        lower_uri = uri.lower()
        if len(uri) < 3 or lower_uri.startswith(("//", "/\\")):
            continue
        hint = next((desc for term, desc in C2_PATH_HINT_TERMS.items() if term in lower_uri), "")
        if not hint:
            continue
        refs = refs_for_string_value(uri, string_records)
        add_unique_indicator(rows_by_type["uri_paths"], seen, "uri-path", uri, "medium", 0.52, uri, f"{hint}; pair this path with network API xrefs or endpoints to confirm C2 routing.", refs)

    for match in method_path_pattern.finditer(text):
        method = match.group(1).upper()
        path_value = match.group(2)
        risk = "high" if method in {"POST", "PUT", "PATCH"} else "medium"
        confidence = 0.62 if risk == "high" else 0.5
        refs = refs_for_string_value(path_value, string_records)
        add_unique_indicator(rows_by_type["http_methods"], seen, "http-method", f"{method} {path_value}", risk, confidence, f"{method} {path_value}", "HTTP method plus path pattern found; POST/PUT/PATCH can indicate upload or exfiltration request shape.", refs, {"method": method, "path": path_value})

    for match in header_pattern.finditer(text):
        header = truncate(match.group(0).strip(), 260)
        lower_header = header.lower()
        risk = "high" if any(term in lower_header for term in ("authorization:", "cookie:", "content-disposition:", "multipart/form-data")) else "medium"
        confidence = 0.62 if risk == "high" else 0.46
        refs = refs_for_string_value(header.split(":", 1)[0], string_records)
        add_unique_indicator(rows_by_type["http_headers"], seen, "http-header", header, risk, confidence, header, "HTTP header/config string found; headers can identify C2 authentication, request structure, or upload bodies.", refs)

    for match in long_dns_label_pattern.finditer(text):
        value = match.group(0).lower()
        refs = refs_for_string_value(value, string_records)
        add_unique_indicator(rows_by_type["dns_markers"], seen, "dns-long-label", value, "high", 0.74, value, "Long encoded-looking DNS label found; this is a DNS C2 or DNS exfiltration candidate when paired with DNS query APIs.", refs)

    for term, description in {**TLS_BYPASS_TERMS, **PROXY_OR_TOR_TERMS}.items():
        if term.lower() in text.lower():
            refs = refs_for_string_value(term, string_records)
            marker_type = "tls-bypass" if term in TLS_BYPASS_TERMS else "proxy-or-tor"
            add_unique_indicator(rows_by_type["transport_markers"], seen, marker_type, term, "high" if marker_type == "tls-bypass" else "medium", 0.58, term, description, refs)

    for term, description in NETWORK_API_TERMS.items():
        matching_refs = [
            xref
            for xref in api_xrefs
            if term.lower() in str(xref.get("api", "")).lower() or term.lower() in str(xref.get("symbol", "")).lower()
        ]
        if not matching_refs and not any(term.lower() in imp.lower() for imp in imports):
            continue
        refs = [ref for xref in matching_refs for ref in xref.get("refs", [])][:16]
        confidence = 0.62 if refs else 0.42
        add_unique_indicator(rows_by_type["network_api_refs"], seen, "network-api", term, "medium", confidence, description, "Binary Ninja import/symbol/xref evidence shows network-capable code. Xrefs identify likely call sites for C2 confirmation.", refs, {"api_refs": matching_refs[:6]})

    flat_rows = [row for rows in rows_by_type.values() for row in rows]
    score = 0
    score += min(28, len(rows_by_type["urls"]) * 7)
    score += min(18, len([row for row in rows_by_type["ips"] if row.get("details", {}).get("classification") == "public"]) * 7)
    score += min(16, len(rows_by_type["domains"]) * 3)
    score += min(14, len(rows_by_type["network_api_refs"]) * 3)
    score += min(10, len(rows_by_type["uri_paths"]) * 4)
    score += min(10, len(rows_by_type["http_methods"]) * 4)
    score += min(8, len(rows_by_type["http_headers"]) * 3)
    score += min(8, len(rows_by_type["dns_markers"]) * 5)
    score += min(8, len(rows_by_type["transport_markers"]) * 3)
    score = min(100, score)
    return {
        **rows_by_type,
        "all": flat_rows,
        "score": score,
        "summary": (
            f"{len(rows_by_type['urls'])} URLs, {len(rows_by_type['domains'])} domains, "
            f"{len(rows_by_type['ips'])} IPs, {len(rows_by_type['ports'])} ports, "
            f"{len(rows_by_type['http_methods'])} HTTP method/path markers, "
            f"{len(rows_by_type['http_headers'])} HTTP headers, {len(rows_by_type['dns_markers'])} DNS markers, "
            f"{len(rows_by_type['network_api_refs'])} network API indicators"
        ),
    }


def build_function_evidence(
    bv: Any,
    api_xrefs: list[dict[str, Any]],
    string_records: list[dict[str, Any]],
    max_functions: int,
    max_function_chars: int,
) -> list[dict[str, Any]]:
    refs_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for xref in api_xrefs:
        for ref in xref.get("refs", []) or []:
            label = str(ref.get("function", ""))
            if label:
                refs_by_function[label].append(xref)
    strings_by_function: dict[str, list[str]] = defaultdict(list)
    for record in string_records:
        preview = str(record.get("preview") or record.get("value") or "")
        for ref in record.get("xrefs", []) or []:
            label = str(ref.get("function", ""))
            if label and preview:
                strings_by_function[label].append(preview)

    try:
        functions = list(getattr(bv, "functions", []) or [])[:max_functions]
    except Exception:
        functions = []

    output: list[dict[str, Any]] = []
    for func in functions:
        label = binaryninja_function_label(func)
        text = function_text(func, max_function_chars)
        xrefs = refs_by_function.get(label, [])
        local_strings = strings_by_function.get(label, [])[:60]
        api_terms = sorted({str(xref.get("api", "")) for xref in xrefs if xref.get("api")}, key=str.lower)
        combined = "\n".join([text] + api_terms + local_strings)
        network_hits = collect_term_hits(combined, NETWORK_API_TERMS)
        c2_hits = collect_term_hits(combined, {**C2_PROTOCOL_TERMS, **C2_PATH_HINT_TERMS, **NETWORK_USER_AGENT_TERMS})
        source_hits = collect_term_hits(combined, EXFIL_SOURCE_TERMS)
        staging_hits = collect_term_hits(combined, EXFIL_STAGING_TERMS)
        upload_hits = collect_term_hits(combined, EXFIL_UPLOAD_TERMS)
        tls_hits = collect_term_hits(combined, TLS_BYPASS_TERMS)
        proxy_hits = collect_term_hits(combined, PROXY_OR_TOR_TERMS)
        cloud_hits = collect_term_hits(combined, CLOUD_EXFIL_ENDPOINT_TERMS)
        role_tags: set[str] = set()
        if network_hits or any(term in api_terms for term in NETWORK_API_TERMS):
            role_tags.add("network")
        if c2_hits:
            role_tags.add("c2_protocol")
        if source_hits:
            role_tags.add("exfil_source")
        if staging_hits:
            role_tags.add("exfil_staging")
        if upload_hits:
            role_tags.add("exfil_upload")
        if tls_hits:
            role_tags.add("tls_bypass")
        if proxy_hits:
            role_tags.add("proxy_or_tor")
        if cloud_hits:
            role_tags.add("cloud_endpoint")
        if not role_tags:
            continue
        network_score = min(100, len(network_hits) * 9 + len(c2_hits) * 10 + len(tls_hits) * 5 + len(proxy_hits) * 5)
        exfil_score = min(100, len(source_hits) * 12 + len(staging_hits) * 10 + len(upload_hits) * 12 + len(cloud_hits) * 10)
        if "network" in role_tags and ("exfil_source" in role_tags or "exfil_upload" in role_tags):
            exfil_score = min(100, exfil_score + 25)
        output.append(
            {
                "function_label": label,
                "function": function_label_name(label),
                "address": address_to_hex(getattr(func, "start", "")),
                "role_tags": sorted(role_tags),
                "network_score": network_score,
                "exfil_score": exfil_score,
                "api_terms": api_terms[:40],
                "network_terms": network_hits[:30],
                "c2_terms": c2_hits[:30],
                "exfil_source_terms": source_hits[:30],
                "exfil_staging_terms": staging_hits[:30],
                "exfil_upload_terms": upload_hits[:30],
                "tls_terms": tls_hits[:20],
                "proxy_terms": proxy_hits[:20],
                "cloud_terms": cloud_hits[:20],
                "string_terms": local_strings[:40],
                "snippet": truncate(text, 2200),
                "api_xrefs": xrefs[:25],
            }
        )
    output.sort(key=lambda item: (-(item["network_score"] + item["exfil_score"]), str(item["function_label"])))
    return output[:500]


def extract_mlil_call_operands(
    bv: Any,
    api_terms: list[str],
    max_functions: int,
    max_instructions_per_function: int = 2500,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    try:
        functions = list(getattr(bv, "functions", []) or [])[:max_functions]
    except Exception:
        functions = []
    lowered_api_terms = [(term, term.lower()) for term in api_terms]
    for func in functions:
        label = binaryninja_function_label(func)
        for il_name in ("mlil", "hlil", "llil"):
            try:
                il_obj = getattr(func, il_name, None)
            except Exception:
                il_obj = None
            for inst in il_instruction_items(il_obj, limit=max_instructions_per_function):
                try:
                    operation = str(getattr(inst, "operation", "") or "")
                    inst_text = str(inst)
                except Exception:
                    continue
                lowered = f"{operation}\n{inst_text}".lower()
                if "call" not in lowered and not any(term_lower in lowered for _term, term_lower in lowered_api_terms):
                    continue
                matched_apis = [term for term, term_lower in lowered_api_terms if term_lower in lowered][:12]
                if not matched_apis and "call" not in lowered:
                    continue
                try:
                    params = list(getattr(inst, "params", []) or [])
                except Exception:
                    params = []
                try:
                    dest = getattr(inst, "dest", None)
                except Exception:
                    dest = None
                param_text = [il_operand_text(param) for param in params[:14]]
                dest_text = il_operand_text(dest) if dest is not None else ""
                evidence_text = "\n".join([inst_text, dest_text] + param_text)
                matched_roles = classify_terms(matched_apis + [evidence_text])
                if not matched_roles and "call" in lowered:
                    continue
                immediates = re.findall(r"(?i)\b0x[0-9a-f]{2,16}\b|\b\d{2,10}\b", evidence_text)
                quoted = re.findall(r"['\"]([^'\"]{3,220})['\"]", evidence_text)
                address = address_to_hex(getattr(inst, "address", "") or "")
                key = (label, il_name, address, hashlib.sha256(inst_text.encode("utf-8", errors="ignore")).hexdigest()[:16])
                if key in seen:
                    continue
                seen.add(key)
                category = "c2_data_exfiltration" if any(role.startswith("exfil") for role in matched_roles) else "c2_network_communications"
                if "network" in matched_roles and any(role.startswith("exfil") for role in matched_roles):
                    category = "dual_c2_and_exfil"
                confidence = 0.48 + (0.12 if matched_apis else 0) + (0.08 if params else 0) + (0.05 if immediates or quoted else 0)
                findings.append(
                    {
                        "type": "il_call_operand",
                        "category": category,
                        "il": il_name.upper(),
                        "operation": operation,
                        "function_label": label,
                        "function": function_label_name(label),
                        "address": address,
                        "api_terms": matched_apis,
                        "roles": matched_roles,
                        "confidence": round(min(0.94, confidence), 2),
                        "destination": dest_text,
                        "parameters": param_text,
                        "immediates": immediates[:24],
                        "quoted_literals": quoted[:18],
                        "instruction_text": truncate(inst_text, 1200),
                        "evidence": [
                            f"{il_name.upper()} instruction: {truncate(inst_text, 520)}",
                            "Destination: " + dest_text if dest_text else "",
                            "Parameters: " + " | ".join(param_text[:8]) if param_text else "",
                            "API terms: " + ", ".join(matched_apis) if matched_apis else "",
                            "Roles: " + ", ".join(matched_roles) if matched_roles else "",
                        ],
                    }
                )
                if len(findings) >= 900:
                    return findings
    findings.sort(key=lambda item: (-float(item.get("confidence", 0.0)), str(item.get("function_label", ""))))
    return findings[:900]


def evidence_by_function(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(item.get("function_label", "")): item for item in report.get("function_evidence", []) if item.get("function_label")}


def network_rows_of_type(report: dict[str, Any], types: set[str]) -> list[dict[str, Any]]:
    network = report.get("network_indicators", {}) or {}
    return [item for item in network.get("all", []) if str(item.get("type", "")) in types]


def finding(
    category: str,
    detector: str,
    title: str,
    severity: str,
    confidence: float,
    evidence: list[str],
    explanation: str,
    function_label: str = "",
    details: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    return {
        "category": category,
        "detector": detector,
        "title": title,
        "severity": severity,
        "confidence": round(min(0.99, max(0.0, confidence)), 2),
        "function_label": function_label,
        "function": function_label_name(function_label) if function_label else "",
        "evidence": [value for value in evidence if value][:18],
        "details": details or {},
        "explanation": explanation,
    }


def derive_c2_communication_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    network = report.get("network_indicators", {}) or {}
    endpoints = network_rows_of_type(report, {"url", "domain", "ip", "port"})
    high_endpoints = [row for row in endpoints if row.get("risk") == "high"]
    api_rows = network_rows_of_type(report, {"network-api"})
    methods = network_rows_of_type(report, {"http-method", "http-header", "uri-path", "user-agent"})
    dns_markers = network_rows_of_type(report, {"dns-long-label"})
    transport_markers = network_rows_of_type(report, {"tls-bypass", "proxy-or-tor"})

    if endpoints:
        findings.append(
            finding(
                "c2_network_communications",
                "static_endpoint_inventory",
                "Static endpoint and network route indicators",
                "high" if high_endpoints else "medium",
                min(0.91, 0.42 + len(endpoints) * 0.035 + len(high_endpoints) * 0.05),
                [f"{row.get('type')}: {row.get('indicator')} ({row.get('risk')})" for row in endpoints[:14]],
                "URLs, domains, IPs, or ports exist in the binary. Public IPs, onion services, DGA-like domains, C2-like paths, and cleartext transports increase confidence.",
                details={"endpoint_count": len(endpoints), "high_risk_count": len(high_endpoints)},
            )
        )

    if api_rows:
        refs = [ref for row in api_rows for ref in row.get("xrefs", [])]
        findings.append(
            finding(
                "c2_network_communications",
                "binaryninja_network_api_xrefs",
                "Binary Ninja network API call-site evidence",
                "medium",
                min(0.9, 0.5 + len(refs) * 0.02 + len(api_rows) * 0.02),
                [f"{row.get('indicator')}: {len(row.get('xrefs', []))} xref(s)" for row in api_rows[:14]],
                "Binary Ninja resolved network-capable imports/symbols and code references. These are the best starting points for confirming whether endpoint strings are contacted as C2.",
                details={"api_count": len(api_rows), "xref_count": len(refs)},
            )
        )

    if methods:
        post_like = [row for row in methods if str(row.get("indicator", "")).upper().startswith(("POST ", "PUT ", "PATCH "))]
        findings.append(
            finding(
                "c2_network_communications",
                "http_request_shape",
                "HTTP request shape and C2 routing markers",
                "high" if post_like else "medium",
                min(0.88, 0.45 + len(methods) * 0.035 + len(post_like) * 0.06),
                [f"{row.get('type')}: {row.get('indicator')}" for row in methods[:14]],
                "HTTP methods, headers, User-Agent strings, or C2-like URI paths exist. This can reveal beacon, tasking, result, or upload routes.",
                details={"method_header_path_count": len(methods), "post_like_count": len(post_like)},
            )
        )

    if dns_markers or any("DnsQuery" in str(row.get("indicator")) for row in api_rows):
        findings.append(
            finding(
                "c2_network_communications",
                "dns_c2_candidate",
                "DNS C2 or DNS tunnel candidate",
                "high" if dns_markers else "medium",
                0.76 if dns_markers else 0.56,
                [f"{row.get('type')}: {row.get('indicator')}" for row in dns_markers[:10]]
                + [f"api: {row.get('indicator')}" for row in api_rows if "DnsQuery" in str(row.get("indicator"))][:5],
                "DNS query APIs and encoded-looking labels can indicate DNS-based C2, task polling, or tunneling.",
                details={"dns_marker_count": len(dns_markers)},
            )
        )

    if transport_markers:
        findings.append(
            finding(
                "c2_network_communications",
                "transport_evasion_or_tls_policy",
                "Transport policy, proxy, Tor, or TLS validation markers",
                "high" if any(row.get("type") == "tls-bypass" for row in transport_markers) else "medium",
                min(0.86, 0.48 + len(transport_markers) * 0.05),
                [f"{row.get('type')}: {row.get('indicator')}" for row in transport_markers[:12]],
                "Proxy, Tor, or certificate-validation markers affect how C2 traffic may be routed or trusted.",
                details={"marker_count": len(transport_markers)},
            )
        )

    for fn in report.get("function_evidence", []) or []:
        tags = set(fn.get("role_tags", []))
        if "network" in tags and ("c2_protocol" in tags or "proxy_or_tor" in tags or "tls_bypass" in tags or fn.get("network_score", 0) >= 20):
            findings.append(
                finding(
                    "c2_network_communications",
                    "function_request_builder",
                    "Function-level C2 request or beacon builder candidate",
                    "high" if fn.get("network_score", 0) >= 45 else "medium",
                    min(0.92, 0.46 + fn.get("network_score", 0) / 140),
                    [f"roles: {', '.join(fn.get('role_tags', []))}", f"apis: {', '.join(fn.get('api_terms', [])[:10])}"]
                    + [f"string: {value}" for value in fn.get("string_terms", [])[:6]],
                    "Binary Ninja function text, API xrefs, and string xrefs cluster network/C2 protocol terms in the same function.",
                    function_label=fn.get("function_label", ""),
                    details={"network_score": fn.get("network_score"), "terms": fn.get("c2_terms", [])[:12]},
                )
            )

    for call in report.get("mlil_call_operands", []) or []:
        roles = set(call.get("roles", []))
        if "network" in roles or call.get("category") in {"c2_network_communications", "dual_c2_and_exfil"}:
            findings.append(
                finding(
                    "c2_network_communications",
                    "il_network_call_operands",
                    "IL-level network call operand evidence",
                    "medium",
                    min(0.88, float(call.get("confidence", 0.5)) + 0.05),
                    call.get("evidence", [])[:8],
                    "Binary Ninja IL exposed a network call or operand context. Review parameters for host, path, method, port, or buffer origin.",
                    function_label=call.get("function_label", ""),
                    details={"il": call.get("il"), "address": call.get("address"), "api_terms": call.get("api_terms", [])},
                )
            )

    findings.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item["severity"], 9), -item["confidence"], item["title"]))
    return dedupe_findings(findings)[:180]


def derive_c2_exfiltration_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    network = report.get("network_indicators", {}) or {}
    upload_markers = network_rows_of_type(report, {"http-method", "http-header", "url", "domain"})
    upload_markers = [
        row
        for row in upload_markers
        if any(
            term in str(row.get("indicator", "")).lower()
            for term in (
                "post ",
                "put ",
                "patch ",
                "upload",
                "multipart",
                "content-disposition",
                "application/octet-stream",
                "filename=",
                "discord.com/api/webhooks",
                "api.telegram.org/bot",
                "hooks.slack.com/services",
                "dropbox",
                "googleapis.com/upload",
                "s3.amazonaws.com",
            )
        )
    ]
    dns_markers = network_rows_of_type(report, {"dns-long-label"})

    if upload_markers:
        findings.append(
            finding(
                "c2_data_exfiltration",
                "upload_endpoint_or_body_shape",
                "Upload-capable endpoint or HTTP body shape",
                "high",
                min(0.9, 0.52 + len(upload_markers) * 0.045),
                [f"{row.get('type')}: {row.get('indicator')}" for row in upload_markers[:14]],
                "POST/PUT/PATCH, multipart, filename, binary content, webhook, or cloud upload markers exist. These are strong exfiltration leads when paired with data-source or staging evidence.",
                details={"upload_marker_count": len(upload_markers)},
            )
        )

    for fn in report.get("function_evidence", []) or []:
        tags = set(fn.get("role_tags", []))
        has_source = "exfil_source" in tags
        has_staging = "exfil_staging" in tags
        has_upload = "exfil_upload" in tags or "network" in tags or "cloud_endpoint" in tags
        if has_source and has_upload:
            findings.append(
                finding(
                    "c2_data_exfiltration",
                    "same_function_source_to_network",
                    "Function combines data collection with network/upload capability",
                    "high",
                    min(0.95, 0.58 + fn.get("exfil_score", 0) / 130),
                    [f"roles: {', '.join(fn.get('role_tags', []))}", f"apis: {', '.join(fn.get('api_terms', [])[:12])}"]
                    + [f"source: {item.get('term')} ({item.get('description')})" for item in fn.get("exfil_source_terms", [])[:6]]
                    + [f"upload: {item.get('term')} ({item.get('description')})" for item in fn.get("exfil_upload_terms", [])[:6]],
                    "Binary Ninja grouped source collection and network/upload terms in the same function. This is a high-value static exfiltration candidate.",
                    function_label=fn.get("function_label", ""),
                    details={"exfil_score": fn.get("exfil_score"), "source_terms": fn.get("exfil_source_terms", [])[:12], "upload_terms": fn.get("exfil_upload_terms", [])[:12]},
                )
            )
        elif (has_source and has_staging) or (has_staging and has_upload):
            findings.append(
                finding(
                    "c2_data_exfiltration",
                    "staging_pipeline_candidate",
                    "Function contains data staging, compression, encoding, or upload-adjacent evidence",
                    "medium",
                    min(0.86, 0.46 + fn.get("exfil_score", 0) / 150),
                    [f"roles: {', '.join(fn.get('role_tags', []))}"]
                    + [f"staging: {item.get('term')} ({item.get('description')})" for item in fn.get("exfil_staging_terms", [])[:8]]
                    + [f"string: {value}" for value in fn.get("string_terms", [])[:5]],
                    "The function appears to stage data for movement or sits next to upload-capable code. Review xrefs and callers/callees to confirm the full source-to-sink route.",
                    function_label=fn.get("function_label", ""),
                    details={"exfil_score": fn.get("exfil_score")},
                )
            )

    for call in report.get("mlil_call_operands", []) or []:
        roles = set(call.get("roles", []))
        if any(role.startswith("exfil") for role in roles) or call.get("category") == "dual_c2_and_exfil":
            findings.append(
                finding(
                    "c2_data_exfiltration",
                    "il_exfil_call_operands",
                    "IL-level exfiltration source, staging, or upload operand evidence",
                    "high" if "exfil_upload" in roles and "exfil_source" in roles else "medium",
                    min(0.9, float(call.get("confidence", 0.5)) + 0.06),
                    call.get("evidence", [])[:8],
                    "Binary Ninja IL exposed call operands around data source, staging, or network sink APIs. Review SSA variable origins to confirm whether collected data reaches the outbound buffer.",
                    function_label=call.get("function_label", ""),
                    details={"il": call.get("il"), "address": call.get("address"), "api_terms": call.get("api_terms", [])},
                )
            )

    if dns_markers and any("DnsQuery" in str(item.get("indicator")) for item in (network.get("all") or [])):
        findings.append(
            finding(
                "c2_data_exfiltration",
                "dns_exfil_candidate",
                "DNS exfiltration candidate",
                "high",
                0.78,
                [f"{row.get('type')}: {row.get('indicator')}" for row in dns_markers[:12]],
                "Encoded-looking DNS labels plus DNS query capability can indicate small-chunk exfiltration or tunneling.",
                details={"dns_marker_count": len(dns_markers)},
            )
        )

    source_functions = [fn for fn in report.get("function_evidence", []) or [] if "exfil_source" in set(fn.get("role_tags", []))]
    upload_functions = [fn for fn in report.get("function_evidence", []) or [] if {"network", "exfil_upload"} & set(fn.get("role_tags", []))]
    if source_functions and upload_functions and not any(item.get("detector") == "same_function_source_to_network" for item in findings):
        findings.append(
            finding(
                "c2_data_exfiltration",
                "cross_function_source_and_sink_presence",
                "Data collection and upload/network functions both exist",
                "medium",
                min(0.82, 0.42 + len(source_functions) * 0.025 + len(upload_functions) * 0.025),
                [f"source function: {fn.get('function_label')}" for fn in source_functions[:6]]
                + [f"upload/network function: {fn.get('function_label')}" for fn in upload_functions[:6]],
                "Binary Ninja identified data-source functions and outbound-capable functions in the same binary. This is weaker than same-function evidence but useful for reverse-engineering call graph review.",
                details={"source_function_count": len(source_functions), "upload_function_count": len(upload_functions)},
            )
        )

    findings.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item["severity"], 9), -item["confidence"], item["title"]))
    return dedupe_findings(findings)[:180]


def dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for item in findings:
        key = (
            str(item.get("category", "")),
            str(item.get("detector", "")),
            str(item.get("title", "")),
            str(item.get("function_label", "")),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def score_findings(findings: list[dict[str, Any]], base_score: int = 0) -> int:
    score = base_score
    weights = {"critical": 24, "high": 16, "medium": 8, "low": 3}
    for item in findings:
        score += int(weights.get(str(item.get("severity", "low")), 3) * float(item.get("confidence", 0.4)))
    return min(100, score)


class C2ExfilStaticAnalyzer:
    def __init__(self, options: AnalysisOptions, log: Callable[[str, int], None] = LOGGER.log) -> None:
        self.options = options
        self.log = log
        self.binaryninja, self.bn_import_error = try_import_binaryninja()
        self.binaryninja_headless_config = configure_binaryninja_headless(self.binaryninja) if self.binaryninja is not None else {}
        self.binaryninja_license_blocked = False
        self.binaryninja_license_detail = ""
        if self.binaryninja is None:
            self._log(f"Binary Ninja API unavailable: {self.bn_import_error}", logging.WARNING)
        else:
            self._log("Binary Ninja headless API import available.", logging.INFO)

    def _log(self, message: str, level: int = logging.INFO) -> None:
        try:
            self.log(level, message)
        except TypeError:
            self.log(message, level)
        except Exception:
            LOGGER.log(level, message)

    def _run_stage(
        self,
        report: dict[str, Any],
        stage_name: str,
        target_key: Optional[str],
        producer: Callable[[], Any],
        default: Any,
    ) -> Any:
        started = dt.datetime.now()
        try:
            result = producer()
            if target_key:
                report[target_key] = result
            report.setdefault("pipeline_log", []).append(
                {
                    "stage": stage_name,
                    "target": target_key or "",
                    "status": "ok",
                    "elapsed_seconds": round((dt.datetime.now() - started).total_seconds(), 3),
                }
            )
            return result
        except Exception as exc:
            fallback = default() if callable(default) else default
            if target_key:
                report[target_key] = fallback
            report.setdefault("stage_errors", []).append(
                {
                    "stage": stage_name,
                    "target": target_key or "",
                    "error": str(exc),
                    "traceback": compact_traceback(exc),
                }
            )
            report.setdefault("errors", []).append(f"Stage failed: {stage_name}: {exc}")
            LOGGER.debug("%s failed:\n%s", stage_name, compact_traceback(exc))
            return fallback
        finally:
            gc.collect()

    def base_report(self, path: Path, started: dt.datetime) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "app": APP_NAME,
            "path": str(path),
            "file_name": path.name,
            "generated_at": started.isoformat(timespec="seconds"),
            "static_only": True,
            "executed_sample": False,
            "status": "started",
            "analysis_mode": "",
            "size": 0,
            "md5": "",
            "sha1": "",
            "sha256": "",
            "byte_scan_truncated": False,
            "binaryninja": {},
            "sections": [],
            "imports": [],
            "strings_sample": [],
            "decoded_string_count": 0,
            "binaryninja_string_records": [],
            "binaryninja_api_xrefs": [],
            "function_evidence": [],
            "mlil_call_operands": [],
            "network_indicators": {},
            "c2_network_communications": [],
            "c2_data_exfiltration": [],
            "scores": {"c2_network_communications": 0, "c2_data_exfiltration": 0, "overall": 0},
            "summary": "",
            "pipeline_log": [],
            "stage_errors": [],
            "errors": [],
            "report_path": "",
            "elapsed_seconds": 0.0,
            "scope_guardrails": [
                "No sample execution.",
                "Only C2 network communications and C2 data exfiltration are reported.",
                "Ransomware, CWE, persistence, decryptor, and generic malware capability categories are intentionally excluded.",
            ],
        }

    def analyze_path(self, path: Path) -> dict[str, Any]:
        started = dt.datetime.now()
        report = self.base_report(path, started)
        bv = None
        raw = b""
        raw_strings: list[str] = []
        try:
            self._log(f"Analyzing {path}", logging.INFO)
            report["size"] = path.stat().st_size
            report.update(file_hashes(path))
            raw, truncated = read_limited_bytes(path, self.options.max_file_mb)
            report["byte_scan_truncated"] = truncated
            report["sections"] = parse_pe_sections(raw)
            ascii_strings = extract_ascii_strings(raw, self.options.min_string_length, self.options.max_strings)
            utf16_strings = extract_utf16le_strings(raw, self.options.min_string_length, self.options.max_strings // 2)
            raw_strings = list(dict.fromkeys(ascii_strings + utf16_strings))
            decoded_strings = expand_decoded_strings(raw_strings)
            report["decoded_string_count"] = max(0, len(decoded_strings) - len(raw_strings))

            if self.binaryninja is None or self.binaryninja_license_blocked:
                if not self.options.allow_byte_fallback:
                    reason = self.binaryninja_license_detail if self.binaryninja_license_blocked else str(self.bn_import_error)
                    raise RuntimeError(reason)
                self._complete_byte_fallback(report, decoded_strings, "binaryninja_unavailable_or_blocked")
                return report

            load = getattr(self.binaryninja, "load", None)
            if load is None:
                raise RuntimeError("binaryninja.load is unavailable")
            try:
                bv = load(str(path), update_analysis=False, options=dict(BINARYNINJA_LOAD_OPTIONS))
            except Exception as exc:
                if is_binaryninja_license_error(exc):
                    self.binaryninja_license_blocked = True
                    self.binaryninja_license_detail = f"{exc}\n\n{binaryninja_license_help()}"
                    if self.options.allow_byte_fallback:
                        self._complete_byte_fallback(report, decoded_strings, "binaryninja_headless_license_unavailable")
                        return report
                raise
            if bv is None:
                raise RuntimeError("Binary Ninja returned no BinaryView")
            try:
                bv.update_analysis_and_wait()
            except Exception as exc:
                if is_binaryninja_license_error(exc):
                    self.binaryninja_license_blocked = True
                    self.binaryninja_license_detail = f"{exc}\n\n{binaryninja_license_help()}"
                    if self.options.allow_byte_fallback:
                        self._complete_byte_fallback(report, decoded_strings, "binaryninja_headless_license_unavailable")
                        return report
                raise

            string_records = self._run_stage(report, "Binary Ninja string/xref enumeration", "binaryninja_string_records", lambda: binaryninja_string_records(bv, self.options.max_strings), [])
            bn_strings = [record.get("value", "") for record in string_records if record.get("value")]
            combined_strings = list(dict.fromkeys(decoded_strings + bn_strings))
            imports = self._run_stage(report, "Binary Ninja import/symbol enumeration", "imports", lambda: binaryninja_imports(bv), [])
            api_xrefs = self._run_stage(report, "Binary Ninja API xref extraction", "binaryninja_api_xrefs", lambda: binaryninja_api_xrefs(bv, all_api_terms()), [])
            functions = self._run_stage(report, "Binary Ninja function list enumeration", None, lambda: list(getattr(bv, "functions", []) or []), [])
            report["strings_sample"] = [truncate(value, 260) for value in combined_strings[:700]]
            report["binaryninja"] = {
                "available": True,
                "used": True,
                "api_mode": "headless_external_python",
                "headless_api": True,
                "view_type": str(getattr(bv, "view_type", "") or ""),
                "arch": str(getattr(bv, "arch", "") or ""),
                "platform": str(getattr(bv, "platform", "") or ""),
                "entry_point": address_to_hex(getattr(bv, "entry_point", 0) or 0),
                "image_base": address_to_hex(getattr(bv, "start", 0) or 0),
                "function_count": len(functions),
                "string_record_count": len(string_records),
                "api_xref_count": len(api_xrefs),
                "headless_configuration": self.binaryninja_headless_config,
                "features_used": [
                    "BinaryView.update_analysis_and_wait()",
                    "BinaryView.get_symbols()",
                    "BinaryView.strings",
                    "BinaryView.get_code_refs()",
                    "BinaryView.functions",
                    "Function.hlil/mlil/llil text",
                    "IL call operand extraction" if self.options.enable_deep_il else "IL call operand extraction disabled",
                ],
            }
            report["analysis_mode"] = "binaryninja_headless_static"
            self._run_stage(
                report,
                "Function evidence graph construction",
                "function_evidence",
                lambda: build_function_evidence(bv, api_xrefs, string_records, self.options.max_functions, self.options.max_function_chars),
                [],
            )
            if self.options.enable_deep_il:
                self._run_stage(
                    report,
                    "MLIL/HLIL/LLIL call operand extraction",
                    "mlil_call_operands",
                    lambda: extract_mlil_call_operands(bv, all_api_terms(), self.options.max_functions),
                    [],
                )
            self._run_stage(
                report,
                "Network/C2 indicator extraction",
                "network_indicators",
                lambda: extract_network_indicators(combined_strings, imports, string_records, api_xrefs, report.get("function_evidence", [])),
                {},
            )
            self._finish_report(report)
            report["status"] = "ok"
        except Exception as exc:
            report["status"] = "error"
            report["errors"].append(f"{exc}\n{compact_traceback(exc)}")
            LOGGER.exception("Analysis failed for %s", path)
        finally:
            if bv is not None:
                try:
                    bv.file.close()
                except Exception as close_exc:
                    report["errors"].append(f"Failed to close BinaryView: {close_exc}")
            report["elapsed_seconds"] = round((dt.datetime.now() - started).total_seconds(), 3)
            if self.options.write_individual_reports:
                out = self.options.output_dir / f"{safe_name(path.stem)}_{now_stamp()}_c2_exfil_report.json"
                try:
                    json_save(out, report)
                    report["report_path"] = str(out)
                    json_save(out, report)
                except Exception as save_exc:
                    report["errors"].append(f"Failed to write report: {save_exc}")
        return report

    def _complete_byte_fallback(self, report: dict[str, Any], strings: list[str], reason: str) -> None:
        report["status"] = "byte_scan_only"
        report["analysis_mode"] = "byte_scan_only"
        report["binaryninja"] = {
            "available": self.binaryninja is not None,
            "used": False,
            "headless_api": False,
            "reason": reason,
            "detail": self.binaryninja_license_detail or self.bn_import_error or "",
            "limitations": [
                "Binary Ninja BinaryView, function, xref, and IL analysis were not used.",
                "Findings are based on raw bytes, PE sections, printable strings, and decoded strings only.",
            ],
        }
        report["strings_sample"] = [truncate(value, 260) for value in strings[:700]]
        report["imports"] = []
        report["binaryninja_string_records"] = []
        report["binaryninja_api_xrefs"] = []
        report["function_evidence"] = []
        report["mlil_call_operands"] = []
        self._run_stage(
            report,
            "Byte fallback network/C2 indicator extraction",
            "network_indicators",
            lambda: extract_network_indicators(strings, [], [], [], []),
            {},
        )
        self._finish_report(report)

    def _finish_report(self, report: dict[str, Any]) -> None:
        c2 = self._run_stage(report, "C2 communication finding derivation", "c2_network_communications", lambda: derive_c2_communication_findings(report), [])
        exfil = self._run_stage(report, "C2 exfiltration finding derivation", "c2_data_exfiltration", lambda: derive_c2_exfiltration_findings(report), [])
        network_score = int((report.get("network_indicators", {}) or {}).get("score", 0) or 0)
        c2_score = score_findings(c2, base_score=network_score // 2)
        exfil_score = score_findings(exfil)
        report["scores"] = {
            "c2_network_communications": c2_score,
            "c2_data_exfiltration": exfil_score,
            "overall": max(c2_score, exfil_score),
        }
        report["summary"] = (
            f"C2 communications: {len(c2)} finding(s), score {c2_score}/100. "
            f"C2 exfiltration: {len(exfil)} finding(s), score {exfil_score}/100. "
            f"Network indicators: {(report.get('network_indicators', {}) or {}).get('summary', 'none')}."
        )


def isolated_worker_exit_code(exitcode: Optional[int]) -> str:
    if exitcode is None:
        return "unknown"
    try:
        unsigned = int(exitcode) & 0xFFFFFFFF
    except Exception:
        return str(exitcode)
    if unsigned == 0xC0000005:
        return f"{exitcode} (0xC0000005 access violation)"
    return f"{exitcode} (0x{unsigned:08X})"


def isolated_analyze_path_worker(path_value: str, options_payload: dict[str, Any], result_path_value: str) -> None:
    install_global_exception_logging()
    path = Path(path_value)
    options = analysis_options_from_payload(options_payload)
    LOGGER.info("Isolated analysis worker started for %s", path)
    analyzer = C2ExfilStaticAnalyzer(options, log=LOGGER.log)
    report = analyzer.analyze_path(path)
    json_save(Path(result_path_value), report)
    LOGGER.info("Isolated analysis worker finished for %s", path)


def build_isolated_worker_failure_report(
    path: Path,
    options: AnalysisOptions,
    exitcode: Optional[int],
    result_path: Path,
) -> dict[str, Any]:
    started = dt.datetime.now()
    code_label = isolated_worker_exit_code(exitcode)
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "app": APP_NAME,
        "path": str(path),
        "file_name": path.name,
        "generated_at": started.isoformat(timespec="seconds"),
        "static_only": True,
        "executed_sample": False,
        "status": "worker_crashed_byte_scan_only",
        "analysis_mode": "isolated_worker_failed_byte_scan_only",
        "size": 0,
        "md5": "",
        "sha1": "",
        "sha256": "",
        "byte_scan_truncated": False,
        "binaryninja": {
            "available": None,
            "used": False,
            "headless_api": False,
            "reason": "isolated_binaryninja_worker_failed",
            "worker_exit_code": code_label,
            "missing_result_path": str(result_path),
            "detail": "The Binary Ninja analysis ran in a child process and exited before writing a report. The GUI process stayed alive.",
        },
        "sections": [],
        "imports": [],
        "strings_sample": [],
        "decoded_string_count": 0,
        "binaryninja_string_records": [],
        "binaryninja_api_xrefs": [],
        "function_evidence": [],
        "mlil_call_operands": [],
        "network_indicators": {},
        "c2_network_communications": [],
        "c2_data_exfiltration": [],
        "scores": {"c2_network_communications": 0, "c2_data_exfiltration": 0, "overall": 0},
        "summary": "",
        "pipeline_log": [],
        "stage_errors": [],
        "errors": [
            f"Isolated Binary Ninja worker exited before producing a report: {code_label}. "
            "If the code is 0xC0000005, this is a native access violation in Binary Ninja or a loaded analysis component."
        ],
        "report_path": "",
        "elapsed_seconds": 0.0,
        "scope_guardrails": [
            "No sample execution.",
            "Only C2 network communications and C2 data exfiltration are reported.",
            "Ransomware, CWE, persistence, decryptor, and generic malware capability categories are intentionally excluded.",
        ],
    }

    try:
        report["size"] = path.stat().st_size
        report.update(file_hashes(path))
        raw, truncated = read_limited_bytes(path, options.max_file_mb)
        report["byte_scan_truncated"] = truncated
        report["sections"] = parse_pe_sections(raw)
        ascii_strings = extract_ascii_strings(raw, options.min_string_length, options.max_strings)
        utf16_strings = extract_utf16le_strings(raw, options.min_string_length, options.max_strings // 2)
        raw_strings = list(dict.fromkeys(ascii_strings + utf16_strings))
        decoded_strings = expand_decoded_strings(raw_strings)
        report["decoded_string_count"] = max(0, len(decoded_strings) - len(raw_strings))
        report["strings_sample"] = [truncate(value, 260) for value in decoded_strings[:700]]
        report["network_indicators"] = extract_network_indicators(decoded_strings, [], [], [], [])
        c2 = derive_c2_communication_findings(report)
        exfil = derive_c2_exfiltration_findings(report)
        report["c2_network_communications"] = c2
        report["c2_data_exfiltration"] = exfil
        c2_score = score_findings(c2, base_score=int((report["network_indicators"] or {}).get("score", 0) or 0) // 2)
        exfil_score = score_findings(exfil)
        report["scores"] = {"c2_network_communications": c2_score, "c2_data_exfiltration": exfil_score, "overall": max(c2_score, exfil_score)}
        report["summary"] = (
            f"Binary Ninja isolated worker failed ({code_label}); byte-scan-only fallback completed. "
            f"C2 communications: {len(c2)} finding(s). C2 exfiltration: {len(exfil)} finding(s)."
        )
    except Exception as exc:
        report["errors"].append(f"Byte-scan fallback after worker failure also failed: {exc}\n{compact_traceback(exc)}")
        report["summary"] = f"Binary Ninja isolated worker failed ({code_label}); fallback report could not be completed."
    finally:
        report["elapsed_seconds"] = round((dt.datetime.now() - started).total_seconds(), 3)

    if options.write_individual_reports:
        out = options.output_dir / f"{safe_name(path.stem)}_{now_stamp()}_worker_failure_report.json"
        try:
            json_save(out, report)
            report["report_path"] = str(out)
            json_save(out, report)
        except Exception as save_exc:
            report["errors"].append(f"Failed to write worker failure report: {save_exc}")
    return report


def gather_input_paths(inputs: list[str], options: AnalysisOptions) -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    for item in inputs:
        path = Path(item).expanduser()
        if path.is_file():
            candidates = [path]
        elif path.is_dir():
            iterator = path.rglob("*") if options.recursive else path.glob("*")
            candidates = [candidate for candidate in iterator if candidate.is_file()]
        else:
            LOGGER.warning("Input does not exist: %s", item)
            continue
        for candidate in candidates:
            if options.extensions and candidate.suffix.lower() not in options.extensions:
                continue
            try:
                resolved = candidate.resolve()
            except Exception:
                resolved = candidate
            if resolved in seen:
                continue
            seen.add(resolved)
            paths.append(resolved)
    return sorted(paths, key=lambda value: str(value).lower())


def slim_report_for_aggregate(report: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "schema",
        "path",
        "file_name",
        "generated_at",
        "static_only",
        "executed_sample",
        "status",
        "analysis_mode",
        "size",
        "md5",
        "sha1",
        "sha256",
        "byte_scan_truncated",
        "binaryninja",
        "sections",
        "imports",
        "strings_sample",
        "network_indicators",
        "c2_network_communications",
        "c2_data_exfiltration",
        "scores",
        "summary",
        "errors",
        "stage_errors",
        "report_path",
        "elapsed_seconds",
        "scope_guardrails",
    }
    slim = {key: report.get(key) for key in keep if key in report}
    slim["binaryninja_api_xrefs"] = (report.get("binaryninja_api_xrefs") or [])[:120]
    slim["function_evidence"] = (report.get("function_evidence") or [])[:120]
    slim["mlil_call_operands"] = (report.get("mlil_call_operands") or [])[:120]
    return slim


def write_csv_summary(path: Path, reports: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "file_name",
        "path",
        "status",
        "analysis_mode",
        "sha256",
        "size",
        "bn_used",
        "c2_score",
        "exfil_score",
        "overall_score",
        "c2_findings",
        "exfil_findings",
        "urls",
        "domains",
        "ips",
        "network_apis",
        "summary",
        "report_path",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for report in reports:
            network = report.get("network_indicators", {}) or {}
            scores = report.get("scores", {}) or {}
            writer.writerow(
                {
                    "file_name": report.get("file_name", ""),
                    "path": report.get("path", ""),
                    "status": report.get("status", ""),
                    "analysis_mode": report.get("analysis_mode", ""),
                    "sha256": report.get("sha256", ""),
                    "size": report.get("size", 0),
                    "bn_used": bool((report.get("binaryninja", {}) or {}).get("used")),
                    "c2_score": scores.get("c2_network_communications", 0),
                    "exfil_score": scores.get("c2_data_exfiltration", 0),
                    "overall_score": scores.get("overall", 0),
                    "c2_findings": len(report.get("c2_network_communications", []) or []),
                    "exfil_findings": len(report.get("c2_data_exfiltration", []) or []),
                    "urls": len(network.get("urls", []) or []),
                    "domains": len(network.get("domains", []) or []),
                    "ips": len(network.get("ips", []) or []),
                    "network_apis": len(network.get("network_api_refs", []) or []),
                    "summary": report.get("summary", ""),
                    "report_path": report.get("report_path", ""),
                }
            )


def html_escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def write_html_dashboard(path: Path, reports: list[dict[str, Any]], aggregate_path: Path, csv_path: Optional[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sample_count = len(reports)
    bn_used = sum(1 for report in reports if (report.get("binaryninja", {}) or {}).get("used"))
    c2_count = sum(len(report.get("c2_network_communications", []) or []) for report in reports)
    exfil_count = sum(len(report.get("c2_data_exfiltration", []) or []) for report in reports)
    max_c2 = max([0] + [int((report.get("scores", {}) or {}).get("c2_network_communications", 0) or 0) for report in reports])
    max_exfil = max([0] + [int((report.get("scores", {}) or {}).get("c2_data_exfiltration", 0) or 0) for report in reports])
    rows: list[str] = []
    for report in sorted(reports, key=lambda item: -int((item.get("scores", {}) or {}).get("overall", 0) or 0)):
        scores = report.get("scores", {}) or {}
        network = report.get("network_indicators", {}) or {}
        endpoints = []
        for key in ("urls", "domains", "ips"):
            endpoints.extend(str(row.get("indicator", "")) for row in network.get(key, [])[:4])
        c2_titles = "; ".join(item.get("title", "") for item in (report.get("c2_network_communications", []) or [])[:4])
        exfil_titles = "; ".join(item.get("title", "") for item in (report.get("c2_data_exfiltration", []) or [])[:4])
        rows.append(
            "<tr>"
            f"<td>{html_escape(report.get('file_name', ''))}</td>"
            f"<td>{html_escape(report.get('status', ''))}</td>"
            f"<td>{html_escape(scores.get('c2_network_communications', 0))}</td>"
            f"<td>{html_escape(scores.get('c2_data_exfiltration', 0))}</td>"
            f"<td>{html_escape((report.get('binaryninja', {}) or {}).get('used', False))}</td>"
            f"<td>{html_escape('; '.join(endpoints[:10]))}</td>"
            f"<td>{html_escape(c2_titles)}</td>"
            f"<td>{html_escape(exfil_titles)}</td>"
            f"<td>{html_escape(report.get('sha256', ''))}</td>"
            f"<td>{html_escape(report.get('report_path', ''))}</td>"
            "</tr>"
        )
    csv_link = f"<p>CSV summary: {html_escape(csv_path)}</p>" if csv_path else ""
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html_escape(APP_NAME)}</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #17202a; background: #f7f9fb; }}
    h1 {{ font-size: 24px; margin: 0 0 8px; }}
    .subtle {{ color: #536271; margin-bottom: 18px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 18px 0; }}
    .card {{ background: #fff; border: 1px solid #d8e0e8; border-radius: 6px; padding: 14px; }}
    .metric {{ font-size: 28px; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d8e0e8; }}
    th, td {{ text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid #edf1f5; font-size: 13px; }}
    th {{ background: #eef3f8; position: sticky; top: 0; }}
    code {{ font-family: Consolas, monospace; }}
  </style>
</head>
<body>
  <h1>{html_escape(APP_NAME)}</h1>
  <div class="subtle">Static-only dashboard. Scope is limited to C2 network communications and C2 data exfiltration.</div>
  <div class="cards">
    <div class="card"><div>Samples</div><div class="metric">{sample_count}</div></div>
    <div class="card"><div>Binary Ninja Used</div><div class="metric">{bn_used}</div></div>
    <div class="card"><div>C2 Findings</div><div class="metric">{c2_count}</div></div>
    <div class="card"><div>Exfil Findings</div><div class="metric">{exfil_count}</div></div>
    <div class="card"><div>Max C2 Score</div><div class="metric">{max_c2}</div></div>
    <div class="card"><div>Max Exfil Score</div><div class="metric">{max_exfil}</div></div>
  </div>
  <p>Aggregate JSON: <code>{html_escape(aggregate_path)}</code></p>
  {csv_link}
  <table>
    <thead>
      <tr>
        <th>File</th><th>Status</th><th>C2</th><th>Exfil</th><th>BN</th><th>Endpoints</th><th>C2 Findings</th><th>Exfil Findings</th><th>SHA256</th><th>Report</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def write_aggregate_reports(reports: list[dict[str, Any]], options: AnalysisOptions) -> dict[str, str]:
    options.output_dir.mkdir(parents=True, exist_ok=True)
    stamp = now_stamp()
    aggregate_path = options.output_dir / f"aggregate_{stamp}_c2_exfil.json"
    slim_reports = [slim_report_for_aggregate(report) for report in reports]
    summary = {
        "schema": f"{SCHEMA_VERSION}_aggregate",
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "sample_count": len(reports),
        "binaryninja_used_count": sum(1 for report in reports if (report.get("binaryninja", {}) or {}).get("used")),
        "status_counts": dict(Counter(str(report.get("status", "")) for report in reports)),
        "max_c2_score": max([0] + [int((report.get("scores", {}) or {}).get("c2_network_communications", 0) or 0) for report in reports]),
        "max_exfil_score": max([0] + [int((report.get("scores", {}) or {}).get("c2_data_exfiltration", 0) or 0) for report in reports]),
        "scope": ["c2_network_communications", "c2_data_exfiltration"],
        "reports": slim_reports,
    }
    if options.write_aggregate_report:
        json_save(aggregate_path, summary)
    csv_path: Optional[Path] = None
    if options.write_csv:
        csv_path = options.output_dir / f"summary_{stamp}_c2_exfil.csv"
        write_csv_summary(csv_path, reports)
    html_path: Optional[Path] = None
    if options.write_html:
        html_path = options.output_dir / f"dashboard_{stamp}_c2_exfil.html"
        write_html_dashboard(html_path, reports, aggregate_path, csv_path)
    return {
        "aggregate": str(aggregate_path) if options.write_aggregate_report else "",
        "csv": str(csv_path) if csv_path else "",
        "html": str(html_path) if html_path else "",
    }


def launch_gui(
    initial_inputs: Optional[list[str]] = None,
    initial_options: Optional[AnalysisOptions] = None,
    auto_start: bool = False,
) -> int:
    try:
        from PyQt6.QtCore import QThread, Qt, QTimer, qInstallMessageHandler, pyqtSignal
        from PyQt6.QtGui import QAction, QColor, QFont
        from PyQt6.QtWidgets import (
            QApplication,
            QCheckBox,
            QFileDialog,
            QFormLayout,
            QGroupBox,
            QHBoxLayout,
            QHeaderView,
            QLabel,
            QLineEdit,
            QListWidget,
            QMainWindow,
            QMessageBox,
            QPlainTextEdit,
            QProgressBar,
            QPushButton,
            QSpinBox,
            QSplitter,
            QTabWidget,
            QTableWidget,
            QTableWidgetItem,
            QVBoxLayout,
            QWidget,
        )
    except ImportError:
        print("PyQt6 is required for GUI mode. Install it with: pip install PyQt6", file=sys.stderr)
        return 2

    def qt_message_handler(mode: Any, context: Any, message: str) -> None:
        try:
            LOGGER.debug("Qt: %s", message)
        except Exception:
            pass

    qInstallMessageHandler(qt_message_handler)

    class AnalysisWorker(QThread):
        log_line = pyqtSignal(str)
        progress = pyqtSignal(int, int, str)
        sample_done = pyqtSignal(dict)
        finished_ok = pyqtSignal(dict, list)
        failed = pyqtSignal(str)

        def __init__(self, paths: list[Path], options: AnalysisOptions) -> None:
            super().__init__()
            self.paths = paths
            self.options = options
            self._stop_requested = False

        def request_stop(self) -> None:
            self._stop_requested = True

        def emit_log(self, message: str, level: int = logging.INFO) -> None:
            prefix = logging.getLevelName(level)
            if not isinstance(prefix, str):
                prefix = "INFO"
            self.log_line.emit(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {prefix} {message}")

        def analyzer_log(self, level: int, message: str) -> None:
            self.emit_log(str(message), int(level) if isinstance(level, int) else logging.INFO)

        def analyze_one_isolated(self, path: Path, index: int) -> dict[str, Any]:
            try:
                self.options.output_dir.mkdir(parents=True, exist_ok=True)
                worker_dir = self.options.output_dir / "_isolated_workers"
                worker_dir.mkdir(parents=True, exist_ok=True)
                result_path = worker_dir / f"{safe_name(path.stem)}_{now_stamp()}_{uuid.uuid4().hex}_worker_result.json"
                payload = analysis_options_to_payload(self.options)
                context = multiprocessing.get_context("spawn")
                process = context.Process(
                    target=isolated_analyze_path_worker,
                    args=(str(path), payload, str(result_path)),
                    name=f"C2ExfilStaticWorker-{index}",
                )
                process.start()
                self.emit_log(f"Started isolated Binary Ninja worker PID {process.pid} for {path}", logging.INFO)
                while process.is_alive():
                    process.join(0.5)

                if result_path.exists():
                    try:
                        report = json.loads(result_path.read_text(encoding="utf-8", errors="replace"))
                    finally:
                        try:
                            result_path.unlink()
                        except Exception:
                            pass
                    if process.exitcode not in (0, None):
                        message = f"Isolated worker exited with {isolated_worker_exit_code(process.exitcode)} after writing a report."
                        report.setdefault("errors", []).append(message)
                        self.emit_log(message, logging.WARNING)
                    return report

                message = f"Isolated worker produced no report for {path}; exit code {isolated_worker_exit_code(process.exitcode)}."
                self.emit_log(message, logging.ERROR)
                return build_isolated_worker_failure_report(path, self.options, process.exitcode, result_path)
            except Exception as exc:
                self.emit_log(f"Failed to run isolated analysis worker for {path}: {exc}", logging.ERROR)
                report = build_isolated_worker_failure_report(path, self.options, None, Path(""))
                report.setdefault("errors", []).append(f"Failed to start or monitor isolated worker: {exc}\n{compact_traceback(exc)}")
                return report

        def run(self) -> None:
            try:
                reports: list[dict[str, Any]] = []
                total = len(self.paths)
                for index, path in enumerate(self.paths, 1):
                    if self._stop_requested:
                        self.emit_log("Analysis stopped after the current completed sample.", logging.WARNING)
                        break
                    self.progress.emit(index - 1, total, str(path))
                    self.emit_log(f"[{index}/{total}] Analyzing {path}", logging.INFO)
                    report = self.analyze_one_isolated(path, index)
                    reports.append(report)
                    self.sample_done.emit(report)
                    self.progress.emit(index, total, str(path))
                outputs = write_aggregate_reports(reports, self.options) if reports else {}
                self.finished_ok.emit(outputs, reports)
            except Exception as exc:
                self.failed.emit(f"{exc}\n{compact_traceback(exc)}")

    class MainWindow(QMainWindow):
        def __init__(
            self,
            initial_inputs: Optional[list[str]] = None,
            initial_options: Optional[AnalysisOptions] = None,
            auto_start: bool = False,
        ) -> None:
            super().__init__()
            self.setWindowTitle(APP_NAME)
            self.resize(1340, 860)
            self.worker: Optional[AnalysisWorker] = None
            self.reports: list[dict[str, Any]] = []
            self.outputs: dict[str, str] = {}
            self._safe_slots: list[Any] = []
            self._build_ui()
            self._connect()
            self.append_log(f"GUI console log: {GUI_LOG_FILE}")
            if initial_options is not None:
                self.apply_initial_options(initial_options)
            for value in initial_inputs or []:
                self._add_input(value)
            if auto_start and self.input_list.count() > 0:
                QTimer.singleShot(0, self.start_analysis)

        def show_fatal_exception(self, message: str) -> None:
            self.append_log("Unhandled exception captured. Details were written to the GUI console log.")
            self.append_log(message)
            QMessageBox.critical(
                self,
                APP_NAME,
                f"An unexpected error occurred. The GUI log was written to:\n{GUI_LOG_FILE}\n\n{message[:3500]}",
            )

        def safe_slot(self, func: Callable[..., Any]) -> Callable[..., Any]:
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    return func(*args, **kwargs)
                except TypeError as exc:
                    try:
                        return func()
                    except TypeError:
                        message = compact_traceback(exc)
                        LOGGER.error("GUI callback failed in %s:\n%s", getattr(func, "__name__", repr(func)), message)
                        self.show_fatal_exception(message)
                        return None
                except Exception as exc:
                    message = compact_traceback(exc)
                    LOGGER.error("GUI callback failed in %s:\n%s", getattr(func, "__name__", repr(func)), message)
                    self.show_fatal_exception(message)
                    return None

            self._safe_slots.append(wrapper)
            return wrapper

        def _build_ui(self) -> None:
            central = QWidget()
            root = QVBoxLayout(central)

            input_group = QGroupBox("Analysis Inputs")
            input_layout = QVBoxLayout(input_group)
            button_row = QHBoxLayout()
            self.add_files_button = QPushButton("Add Files")
            self.add_folder_button = QPushButton("Add Folder")
            self.remove_selected_button = QPushButton("Remove Selected")
            self.clear_inputs_button = QPushButton("Clear")
            button_row.addWidget(self.add_files_button)
            button_row.addWidget(self.add_folder_button)
            button_row.addWidget(self.remove_selected_button)
            button_row.addWidget(self.clear_inputs_button)
            button_row.addStretch(1)
            self.input_list = QListWidget()
            input_layout.addLayout(button_row)
            input_layout.addWidget(self.input_list, 1)

            options_group = QGroupBox("Options")
            options_layout = QFormLayout(options_group)
            output_row = QHBoxLayout()
            self.output_edit = QLineEdit(str(DEFAULT_OUTPUT_DIR))
            self.browse_output_button = QPushButton("Browse")
            output_row.addWidget(self.output_edit, 1)
            output_row.addWidget(self.browse_output_button)
            options_layout.addRow("Output folder", output_row)
            self.extensions_edit = QLineEdit(".exe,.dll,.sys,.scr,.ocx,.bin,.so,.dylib")
            options_layout.addRow("Extensions", self.extensions_edit)
            self.max_file_mb_spin = QSpinBox()
            self.max_file_mb_spin.setRange(1, 8192)
            self.max_file_mb_spin.setValue(512)
            options_layout.addRow("Max file MiB", self.max_file_mb_spin)
            self.max_strings_spin = QSpinBox()
            self.max_strings_spin.setRange(100, 250000)
            self.max_strings_spin.setValue(7000)
            options_layout.addRow("Max strings", self.max_strings_spin)
            self.max_functions_spin = QSpinBox()
            self.max_functions_spin.setRange(10, 10000)
            self.max_functions_spin.setValue(400)
            options_layout.addRow("Max functions", self.max_functions_spin)
            self.min_string_spin = QSpinBox()
            self.min_string_spin.setRange(3, 32)
            self.min_string_spin.setValue(5)
            options_layout.addRow("Min string length", self.min_string_spin)
            self.recursive_check = QCheckBox("Recursive folder ingest")
            self.recursive_check.setChecked(True)
            self.byte_fallback_check = QCheckBox("Byte fallback if Binary Ninja is unavailable")
            self.byte_fallback_check.setChecked(True)
            self.deep_il_check = QCheckBox("Deep IL call operand extraction (optional)")
            self.deep_il_check.setChecked(False)
            self.json_check = QCheckBox("Per-sample JSON")
            self.json_check.setChecked(True)
            self.csv_check = QCheckBox("CSV summary")
            self.csv_check.setChecked(True)
            self.html_check = QCheckBox("HTML dashboard")
            self.html_check.setChecked(True)
            option_checks = QHBoxLayout()
            option_checks.addWidget(self.recursive_check)
            option_checks.addWidget(self.byte_fallback_check)
            option_checks.addWidget(self.deep_il_check)
            option_checks.addWidget(self.json_check)
            option_checks.addWidget(self.csv_check)
            option_checks.addWidget(self.html_check)
            options_layout.addRow("Outputs and analysis", option_checks)

            action_row = QHBoxLayout()
            self.start_button = QPushButton("Start Static Analysis")
            self.stop_button = QPushButton("Stop After Current")
            self.stop_button.setEnabled(False)
            self.progress_bar = QProgressBar()
            self.status_label = QLabel("Ready.")
            action_row.addWidget(self.start_button)
            action_row.addWidget(self.stop_button)
            action_row.addWidget(self.progress_bar, 1)
            action_row.addWidget(self.status_label)

            self.summary_table = QTableWidget(0, 9)
            self.summary_table.setHorizontalHeaderLabels(["File", "Status", "C2", "Exfil", "BN", "C2 Findings", "Exfil Findings", "SHA256", "Report"])
            self.summary_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            self.summary_table.horizontalHeader().setSectionResizeMode(8, QHeaderView.ResizeMode.Stretch)
            self.summary_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)

            self.findings_table = QTableWidget(0, 7)
            self.findings_table.setHorizontalHeaderLabels(["File", "Category", "Severity", "Confidence", "Detector", "Function", "Title"])
            self.findings_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            self.findings_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
            self.findings_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.finding_detail = QPlainTextEdit()
            self.finding_detail.setReadOnly(True)
            self.finding_detail.setFont(QFont("Consolas"))
            findings_split = QSplitter(Qt.Orientation.Vertical)
            findings_split.addWidget(self.findings_table)
            findings_split.addWidget(self.finding_detail)
            findings_split.setSizes([430, 260])

            self.indicators_table = QTableWidget(0, 6)
            self.indicators_table.setHorizontalHeaderLabels(["File", "Type", "Risk", "Confidence", "Indicator", "Refs"])
            self.indicators_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            self.indicators_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
            self.indicators_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.indicator_detail = QPlainTextEdit()
            self.indicator_detail.setReadOnly(True)
            self.indicator_detail.setFont(QFont("Consolas"))
            indicators_split = QSplitter(Qt.Orientation.Vertical)
            indicators_split.addWidget(self.indicators_table)
            indicators_split.addWidget(self.indicator_detail)
            indicators_split.setSizes([430, 260])

            self.log_view = QPlainTextEdit()
            self.log_view.setReadOnly(True)
            self.log_view.setFont(QFont("Consolas"))

            self.tabs = QTabWidget()
            self.tabs.addTab(self.summary_table, "Samples")
            self.tabs.addTab(findings_split, "Findings")
            self.tabs.addTab(indicators_split, "Network Evidence")
            self.tabs.addTab(self.log_view, "Log")

            top_split = QSplitter(Qt.Orientation.Horizontal)
            top_split.addWidget(input_group)
            top_split.addWidget(options_group)
            top_split.setSizes([620, 620])
            root.addWidget(top_split)
            root.addLayout(action_row)
            root.addWidget(self.tabs, 1)
            self.setCentralWidget(central)

            toolbar = self.addToolBar("Reports")
            self.open_output_action = QAction("Open Output Folder", self)
            self.open_dashboard_action = QAction("Open Dashboard", self)
            self.open_dashboard_action.setEnabled(False)
            toolbar.addAction(self.open_output_action)
            toolbar.addAction(self.open_dashboard_action)

        def _connect(self) -> None:
            self.add_files_button.clicked.connect(self.safe_slot(self.add_files))
            self.add_folder_button.clicked.connect(self.safe_slot(self.add_folder))
            self.remove_selected_button.clicked.connect(self.safe_slot(self.remove_selected))
            self.clear_inputs_button.clicked.connect(self.safe_slot(self.input_list.clear))
            self.browse_output_button.clicked.connect(self.safe_slot(self.browse_output))
            self.start_button.clicked.connect(self.safe_slot(self.start_analysis))
            self.stop_button.clicked.connect(self.safe_slot(self.stop_analysis))
            self.summary_table.itemSelectionChanged.connect(self.safe_slot(self.show_selected_sample))
            self.findings_table.itemSelectionChanged.connect(self.safe_slot(self.show_selected_finding))
            self.indicators_table.itemSelectionChanged.connect(self.safe_slot(self.show_selected_indicator))
            self.open_output_action.triggered.connect(self.safe_slot(self.open_output_folder))
            self.open_dashboard_action.triggered.connect(self.safe_slot(self.open_dashboard))

        def add_files(self) -> None:
            files, _ = QFileDialog.getOpenFileNames(self, "Select binaries for static analysis")
            for file_name in files:
                self._add_input(file_name)

        def add_folder(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Select folder for static analysis")
            if folder:
                self._add_input(folder)

        def _add_input(self, value: str) -> None:
            existing = {self.input_list.item(i).text() for i in range(self.input_list.count())}
            if value not in existing:
                self.input_list.addItem(value)

        def remove_selected(self) -> None:
            for item in self.input_list.selectedItems():
                self.input_list.takeItem(self.input_list.row(item))

        def browse_output(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Select output folder", self.output_edit.text())
            if folder:
                self.output_edit.setText(folder)

        def gui_options(self) -> AnalysisOptions:
            raw_ext = self.extensions_edit.text().strip()
            extensions: tuple[str, ...]
            if raw_ext == "*":
                extensions = tuple()
            else:
                extensions = tuple(
                    ext.lower() if ext.startswith(".") else f".{ext.lower()}"
                    for ext in (part.strip() for part in raw_ext.split(","))
                    if ext
                )
            return AnalysisOptions(
                recursive=self.recursive_check.isChecked(),
                min_string_length=self.min_string_spin.value(),
                max_strings=self.max_strings_spin.value(),
                max_file_mb=self.max_file_mb_spin.value(),
                max_functions=self.max_functions_spin.value(),
                max_function_chars=12000,
                allow_byte_fallback=self.byte_fallback_check.isChecked(),
                enable_deep_il=self.deep_il_check.isChecked(),
                write_individual_reports=self.json_check.isChecked(),
                write_csv=self.csv_check.isChecked(),
                write_html=self.html_check.isChecked(),
                output_dir=Path(self.output_edit.text()).expanduser(),
                extensions=extensions,
            )

        def input_values(self) -> list[str]:
            return [self.input_list.item(index).text() for index in range(self.input_list.count())]

        def apply_initial_options(self, options: AnalysisOptions) -> None:
            self.output_edit.setText(str(options.output_dir))
            self.extensions_edit.setText("*" if not options.extensions else ",".join(options.extensions))
            self.max_file_mb_spin.setValue(options.max_file_mb)
            self.max_strings_spin.setValue(options.max_strings)
            self.max_functions_spin.setValue(options.max_functions)
            self.min_string_spin.setValue(options.min_string_length)
            self.recursive_check.setChecked(options.recursive)
            self.byte_fallback_check.setChecked(options.allow_byte_fallback)
            self.deep_il_check.setChecked(options.enable_deep_il)
            self.json_check.setChecked(options.write_individual_reports)
            self.csv_check.setChecked(options.write_csv)
            self.html_check.setChecked(options.write_html)

        def start_analysis(self) -> None:
            options = self.gui_options()
            paths = gather_input_paths(self.input_values(), options)
            if not paths:
                QMessageBox.warning(self, APP_NAME, "No matching input files found.")
                return
            self.reports = []
            self.outputs = {}
            self.summary_table.setRowCount(0)
            self.findings_table.setRowCount(0)
            self.indicators_table.setRowCount(0)
            self.finding_detail.clear()
            self.indicator_detail.clear()
            self.log_view.clear()
            self.progress_bar.setRange(0, len(paths))
            self.progress_bar.setValue(0)
            self.status_label.setText(f"Queued {len(paths)} file(s).")
            self.start_button.setEnabled(False)
            self.stop_button.setEnabled(True)
            self.open_dashboard_action.setEnabled(False)
            self.worker = AnalysisWorker(paths, options)
            self.worker.log_line.connect(self.safe_slot(self.append_log))
            self.worker.progress.connect(self.safe_slot(self.update_progress))
            self.worker.sample_done.connect(self.safe_slot(self.add_report))
            self.worker.finished_ok.connect(self.safe_slot(self.analysis_finished))
            self.worker.failed.connect(self.safe_slot(self.analysis_failed))
            self.worker.start()

        def stop_analysis(self) -> None:
            if self.worker is not None:
                self.worker.request_stop()
                self.status_label.setText("Stop requested.")

        def append_log(self, line: str) -> None:
            self.log_view.appendPlainText(line)

        def update_progress(self, done: int, total: int, current: str) -> None:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(done)
            label = f"{done}/{total}"
            if current:
                label += f"  {Path(current).name}"
            self.status_label.setText(label)

        def add_report(self, report: dict[str, Any]) -> None:
            self.reports.append(report)
            self.refresh_tables()

        def analysis_finished(self, outputs: dict[str, str], reports: list[dict[str, Any]]) -> None:
            self.outputs = outputs
            self.reports = reports
            self.refresh_tables()
            self.start_button.setEnabled(True)
            self.stop_button.setEnabled(False)
            self.worker = None
            self.progress_bar.setValue(self.progress_bar.maximum())
            self.status_label.setText(f"Done. {len(reports)} report(s).")
            self.open_dashboard_action.setEnabled(bool(outputs.get("html")))
            self.append_log(f"Aggregate: {outputs.get('aggregate') or 'disabled'}")
            if outputs.get("csv"):
                self.append_log(f"CSV: {outputs['csv']}")
            if outputs.get("html"):
                self.append_log(f"HTML dashboard: {outputs['html']}")
            if reports:
                self.summary_table.selectRow(0)
                self.tabs.setCurrentIndex(0)
            QMessageBox.information(
                self,
                APP_NAME,
                "Static analysis complete. Results are still loaded in the Samples, Findings, and Network Evidence tabs.",
            )

        def analysis_failed(self, message: str) -> None:
            self.start_button.setEnabled(True)
            self.stop_button.setEnabled(False)
            self.worker = None
            self.status_label.setText("Failed.")
            self.append_log(message)
            QMessageBox.critical(self, APP_NAME, message[:4000])

        def severity_color(self, severity: str) -> QColor:
            return {
                "critical": QColor("#b91c1c"),
                "high": QColor("#fca5a5"),
                "medium": QColor("#fde68a"),
                "low": QColor("#dbeafe"),
            }.get(severity.lower(), QColor("#ffffff"))

        def refresh_tables(self) -> None:
            self.summary_table.setRowCount(len(self.reports))
            for row, report in enumerate(self.reports):
                scores = report.get("scores", {}) or {}
                values = [
                    report.get("file_name", ""),
                    report.get("status", ""),
                    str(scores.get("c2_network_communications", 0)),
                    str(scores.get("c2_data_exfiltration", 0)),
                    str(bool((report.get("binaryninja", {}) or {}).get("used"))),
                    str(len(report.get("c2_network_communications", []) or [])),
                    str(len(report.get("c2_data_exfiltration", []) or [])),
                    report.get("sha256", ""),
                    report.get("report_path", ""),
                ]
                for col, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    item.setData(Qt.ItemDataRole.UserRole, report)
                    if col in {2, 3}:
                        score = int(value or 0)
                        if score >= 70:
                            item.setBackground(QColor("#fca5a5"))
                        elif score >= 35:
                            item.setBackground(QColor("#fde68a"))
                    self.summary_table.setItem(row, col, item)

            findings: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for report in self.reports:
                for item in report.get("c2_network_communications", []) or []:
                    findings.append((report, item))
                for item in report.get("c2_data_exfiltration", []) or []:
                    findings.append((report, item))
            self.findings_table.setRowCount(len(findings))
            for row, (report, item_data) in enumerate(findings):
                values = [
                    report.get("file_name", ""),
                    item_data.get("category", ""),
                    item_data.get("severity", ""),
                    str(item_data.get("confidence", "")),
                    item_data.get("detector", ""),
                    item_data.get("function", "") or item_data.get("function_label", ""),
                    item_data.get("title", ""),
                ]
                for col, value in enumerate(values):
                    table_item = QTableWidgetItem(str(value))
                    table_item.setData(Qt.ItemDataRole.UserRole, {"report": report, "finding": item_data})
                    if col == 2:
                        table_item.setBackground(self.severity_color(str(value)))
                    self.findings_table.setItem(row, col, table_item)

            indicators: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for report in self.reports:
                for item in ((report.get("network_indicators", {}) or {}).get("all", []) or []):
                    indicators.append((report, item))
            self.indicators_table.setRowCount(len(indicators))
            for row, (report, item_data) in enumerate(indicators):
                refs = item_data.get("xrefs", []) or []
                values = [
                    report.get("file_name", ""),
                    item_data.get("type", ""),
                    item_data.get("risk", ""),
                    str(item_data.get("confidence", "")),
                    item_data.get("indicator", ""),
                    str(len(refs)),
                ]
                for col, value in enumerate(values):
                    table_item = QTableWidgetItem(str(value))
                    table_item.setData(Qt.ItemDataRole.UserRole, {"report": report, "indicator": item_data})
                    if col == 2:
                        table_item.setBackground(self.severity_color(str(value)))
                    self.indicators_table.setItem(row, col, table_item)
            if self.summary_table.rowCount() and not self.summary_table.selectedIndexes():
                self.summary_table.selectRow(0)
            if self.findings_table.rowCount() and not self.findings_table.selectedIndexes():
                self.findings_table.selectRow(0)
            if self.indicators_table.rowCount() and not self.indicators_table.selectedIndexes():
                self.indicators_table.selectRow(0)

        def show_selected_sample(self) -> None:
            rows = {index.row() for index in self.summary_table.selectedIndexes()}
            if not rows:
                return
            report = self.summary_table.item(min(rows), 0).data(Qt.ItemDataRole.UserRole)
            self.finding_detail.setPlainText(json.dumps(slim_report_for_aggregate(report), indent=2))

        def show_selected_finding(self) -> None:
            rows = {index.row() for index in self.findings_table.selectedIndexes()}
            if not rows:
                return
            payload = self.findings_table.item(min(rows), 0).data(Qt.ItemDataRole.UserRole)
            self.finding_detail.setPlainText(json.dumps(payload.get("finding", {}), indent=2))

        def show_selected_indicator(self) -> None:
            rows = {index.row() for index in self.indicators_table.selectedIndexes()}
            if not rows:
                return
            payload = self.indicators_table.item(min(rows), 0).data(Qt.ItemDataRole.UserRole)
            self.indicator_detail.setPlainText(json.dumps(payload.get("indicator", {}), indent=2))

        def open_output_folder(self) -> None:
            folder = Path(self.output_edit.text()).expanduser()
            folder.mkdir(parents=True, exist_ok=True)
            try:
                os.startfile(str(folder))
            except Exception as exc:
                QMessageBox.warning(self, APP_NAME, str(exc))

        def open_dashboard(self) -> None:
            dashboard = self.outputs.get("html", "")
            if not dashboard:
                return
            try:
                os.startfile(dashboard)
            except Exception as exc:
                QMessageBox.warning(self, APP_NAME, str(exc))

        def closeEvent(self, event: Any) -> None:
            if self.worker is not None and self.worker.isRunning():
                reply = QMessageBox.question(self, APP_NAME, "Analysis is still running. Stop after the current sample and close?")
                if reply != QMessageBox.StandardButton.Yes:
                    event.ignore()
                    return
                self.worker.request_stop()
                self.worker.wait(5000)
            event.accept()

    app = QApplication.instance() or QApplication([sys.argv[0]])
    window = MainWindow(initial_inputs, initial_options, auto_start)
    global WINDOW_REF
    WINDOW_REF = window
    window.show()
    return int(app.exec())


def main(argv: Optional[list[str]] = None) -> int:
    install_global_exception_logging()
    multiprocessing.freeze_support()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args:
        LOGGER.warning(
            "Command-line arguments have been removed; ignoring argument(s): %s. "
            "Use the GUI controls to configure analysis.",
            ", ".join(raw_args),
        )
    LOGGER.info("%s starting in GUI-only mode.", APP_NAME)
    LOGGER.info("GUI console log: %s", GUI_LOG_FILE)
    options = AnalysisOptions()
    return launch_gui([], initial_options=options, auto_start=False)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException as exc:
        log_unhandled_exception(type(exc), exc, exc.__traceback__)
        raise

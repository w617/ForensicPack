"""Read-only Windows Restart Manager diagnostics; never close foreign handles."""
import ctypes
import os
from ctypes import wintypes
from pathlib import Path


def is_elevated():
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


class UniqueProcess(ctypes.Structure):
    _fields_ = [("pid", wintypes.DWORD), ("started", wintypes.FILETIME)]


class ProcessInfo(ctypes.Structure):
    _fields_ = [("process", UniqueProcess), ("app_name", wintypes.WCHAR * 256),
                ("service_name", wintypes.WCHAR * 64), ("application_type", ctypes.c_int),
                ("app_status", wintypes.ULONG), ("session_id", wintypes.DWORD),
                ("restartable", wintypes.BOOL)]


def inspect_file_locks(path):
    path = Path(path).absolute()
    result = {"path": str(path), "elevated": is_elevated(), "processes": [],
              "limitation": "Restart Manager may not report every holder. Access denied can also mean ACLs, attributes or remote locks.",
              "guidance": "Save work and close the relevant application normally, then recheck. Never force-close handles or stop security/system services. Independently reverify the archive before cleanup."}
    if os.name != "nt":
        return {**result, "status": "unsupported", "message": "Windows only."}
    try:
        if not path.is_file() or path.is_symlink():
            return {**result, "status": "unavailable", "message": "Select an existing regular file."}
        dll = ctypes.WinDLL("Rstrtmgr.dll", winmode=0x800)
        start, register, get_list, end = dll.RmStartSession, dll.RmRegisterResources, dll.RmGetList, dll.RmEndSession
        start.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR]
        register.argtypes = [wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
                             wintypes.UINT, ctypes.POINTER(UniqueProcess), wintypes.UINT,
                             ctypes.POINTER(wintypes.LPCWSTR)]
        get_list.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
                             ctypes.POINTER(ProcessInfo), ctypes.POINTER(wintypes.DWORD)]
        end.argtypes = [wintypes.DWORD]
        for function in (start, register, get_list, end):
            function.restype = wintypes.DWORD
        handle, key = wintypes.DWORD(), ctypes.create_unicode_buffer(33)
        code = start(ctypes.byref(handle), 0, key)
        if code:
            return {**result, "status": "unavailable", "winerror": int(code)}
        try:
            files = (wintypes.LPCWSTR * 1)(str(path))
            code = register(handle, 1, files, 0, None, 0, None)
            if code:
                return {**result, "status": "unavailable", "winerror": int(code)}
            needed, count, reasons = wintypes.UINT(), wintypes.UINT(), wintypes.DWORD()
            code = get_list(handle, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reasons))
            for _ in range(4):
                if code != 234:
                    break
                if not 0 < needed.value <= 16384:
                    return {**result, "status": "unavailable", "message": "Process list exceeds diagnostic limit."}
                count = wintypes.UINT(needed.value)
                buffer = (ProcessInfo * count.value)()
                code = get_list(handle, ctypes.byref(needed), ctypes.byref(count), buffer, ctypes.byref(reasons))
                if code == 0:
                    result["processes"] = [{"pid": int(info.process.pid), "application": info.app_name,
                                            "service": info.service_name, "session": int(info.session_id)}
                                           for info in buffer[:count.value]]
            if code:
                return {**result, "status": "unavailable", "winerror": int(code)}
            result["reboot_reasons"] = int(reasons.value)
            return {**result, "status": "holders reported" if result["processes"] else "no holders reported"}
        finally:
            end(handle)
    except (OSError, ValueError, AttributeError) as exc:
        return {**result, "status": "unavailable", "message": str(exc)}

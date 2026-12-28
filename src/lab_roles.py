"""Optional machine policy. Windows resolves enabled group SIDs in the logon token."""
import os
import re

POLICY = r"SOFTWARE\Policies\ForensicPack\LabRoles"


def windows_groups(role):
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, POLICY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return None
    with key:
        try:
            values, kind = winreg.QueryValueEx(key, role)
        except FileNotFoundError:
            return []
        if kind != winreg.REG_MULTI_SZ:
            raise PermissionError("Expected REG_MULTI_SZ for lab role")
        return values


def member(sid):
    import ctypes as c
    from ctypes import wintypes as w
    adv = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    convert = adv.ConvertStringSidToSidW
    convert.argtypes = [w.LPCWSTR, c.POINTER(c.c_void_p)]
    convert.restype = w.BOOL
    check = adv.CheckTokenMembership
    check.argtypes = [w.HANDLE, c.c_void_p, c.POINTER(w.BOOL)]
    check.restype = w.BOOL
    release = kernel.LocalFree
    release.argtypes = [c.c_void_p]
    release.restype = c.c_void_p
    pointer = c.c_void_p()
    enabled = w.BOOL()
    if not convert(sid, c.byref(pointer)):
        raise c.WinError(c.get_last_error())
    try:
        if not check(None, pointer, c.byref(enabled)):
            raise c.WinError(c.get_last_error())
        return bool(enabled.value)
    finally:
        release(pointer)


def enforce(role, groups, check):
    if groups is None:
        return
    if not groups or any(not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", s) for s in groups):
        raise PermissionError(f"Missing or invalid lab group policy for {role}")
    if not any(check(s) for s in groups):
        raise PermissionError(f"Windows group membership required for {role}")


def require(role):
    if os.name == "nt":
        enforce(role, windows_groups(role), member)


def can_view():
    try:
        require("View")
    except OSError:
        return False
    return True

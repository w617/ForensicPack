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


def domain_group(account):
    """Resolve an explicit Windows domain group through the host's directory provider."""
    import ctypes as c
    from ctypes import wintypes as w
    if os.name != "nt":
        raise ValueError("Directory name resolution requires Windows")
    adv = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    lookup = adv.LookupAccountNameW
    lookup.argtypes = [w.LPCWSTR, w.LPCWSTR, w.LPVOID, c.POINTER(w.DWORD),
                       w.LPWSTR, c.POINTER(w.DWORD), c.POINTER(w.DWORD)]
    lookup.restype = w.BOOL
    convert = adv.ConvertSidToStringSidW
    convert.argtypes = [w.LPVOID, c.POINTER(w.LPWSTR)]
    convert.restype = w.BOOL
    kernel.LocalFree.argtypes = [w.LPVOID]
    kernel.LocalFree.restype = w.LPVOID
    domain_size, size, kind = w.DWORD(), w.DWORD(), w.DWORD()
    lookup(None, account, None, c.byref(size), None, c.byref(domain_size), c.byref(kind))
    if c.get_last_error() != 122 or not size.value or not domain_size.value:
        raise c.WinError(c.get_last_error())
    domain = c.create_unicode_buffer(domain_size.value)
    sid = c.create_string_buffer(size.value)
    if not lookup(None, account, sid, c.byref(size), domain, c.byref(domain_size), c.byref(kind)):
        raise c.WinError(c.get_last_error())
    if kind.value not in (2, 4) or account.split(chr(92))[0].casefold() != domain.value.casefold():
        raise ValueError("Expected an exact domain-qualified security group")
    text = w.LPWSTR()
    if not convert(sid, c.byref(text)):
        raise c.WinError(c.get_last_error())
    try:
        return text.value
    finally:
        kernel.LocalFree(text)


def directory_preview(bindings, *, resolve=domain_group, check=member):
    require("Administer")
    roles = {role: [] for role in ("View", "Administer", "Import", "Export", "Assign", "Execute")}
    enabled = []
    for role, group in bindings:
        if role not in roles or not re.fullmatch(r"[A-Za-z0-9_-]+\\[^\\]+", group) or not group.isprintable():
            raise ValueError("Supply a known lab role and DOMAIN-qualified group")
        sid = resolve(group)
        if not re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", sid):
            raise ValueError("Expected an account domain group SID")
        if sid not in roles[role]:
            roles[role].append(sid)
        if check(sid) and role not in enabled:
            enabled.append(role)
    return {"registry": "HKLM\\" + POLICY, "REG_MULTI_SZ": roles, "enabled_in_current_token": enabled,
            "notice": "Preview only. Empty roles deny access under managed policy. Review before independent GPO rollout."}

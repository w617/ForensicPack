import os

import pytest

import lab_roles
from lab_assignment import execute, issue
from lab_policy import change, status
from lab_registry import ingest, register, export_report, collect


def test_policy():
    sid = "S-1-5-32-545"
    lab_roles.enforce("Import", None, lambda _: False)
    lab_roles.enforce("Import", [sid], lambda s: s == sid)
    for groups in ([], [sid], ["not a SID"]):
        with pytest.raises(PermissionError):
            lab_roles.enforce("Import", groups, lambda _: False)


def test_role_boundaries(monkeypatch):
    def deny(role):
        raise PermissionError(role)
    monkeypatch.setattr(lab_roles, "require", deny)
    assert not lab_roles.can_view()
    for function, count, role in [(execute, 5, "Execute"), (issue, 5, "Assign"), (change, 4, "Administer"),
                                  (status, 0, "View"), (register, 0, "View"), (collect, 2, "Import"),
                                  (ingest, 3, "Import"), (export_report, 5, "Export")]:
        with pytest.raises(PermissionError, match=role):
            function(*([None] * count))


@pytest.mark.skipif(os.name != "nt", reason="Windows logon token required")
def test_windows_token():
    assert lab_roles.member("S-1-1-0")
    with pytest.raises(OSError):
        lab_roles.member("invalid")

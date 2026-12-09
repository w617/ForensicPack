"""Validate the PE manifest without opening a UAC prompt."""
import sys
from xml.etree import ElementTree as ET
import pefile


def requested_levels(path):
    pe = pefile.PE(path)
    try:
        for resource in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if resource.id != 24:
                continue
            for name in resource.directory.entries:
                for language in name.directory.entries:
                    data = language.data.struct
                    xml = pe.get_data(data.OffsetToData, data.Size)
                    root = ET.fromstring(xml.decode("utf-8-sig").rstrip("\x00"))
                    for entry in root.iter():
                        if entry.tag.endswith("requestedExecutionLevel"):
                            yield entry.attrib.get("level")
    finally:
        pe.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Expected both launcher paths")
    for path, expected in zip(sys.argv[1:], ("requireAdministrator", "asInvoker")):
        actual = set(requested_levels(path))
        if actual != {expected}:
            raise SystemExit(f"Unexpected launcher manifest: {path}: {actual}, expected {expected}")
        print(f"Validated {expected}: {path}")

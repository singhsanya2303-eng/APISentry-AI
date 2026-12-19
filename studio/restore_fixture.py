"""Exercise the real backup and restore path with isolated simulation data."""
from pathlib import Path
from recovery import checked_copy, local_file


def transfer(source, destination, restore):
    settings = {"simulation": True}
    checked_copy(local_file(source, "trial", settings),
                 local_file(destination, "trial", settings),
                 "trial", settings, restore=restore)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] not in (["backup"], ["restore"]):
        raise SystemExit("Expected backup or restore")
    transfer(Path("/incoming"), Path("/data"), sys.argv[1] == "restore")

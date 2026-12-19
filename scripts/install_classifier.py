"""Restore only known files from a trusted local archive. Never deserialize here."""

from pathlib import Path
import hashlib, sys, tempfile, zipfile
from check_frozen import FOLDER, expected_hashes


def restore(archive, destination):
    hashes = expected_hashes()
    # Supporting fixture pinned from the supplied archive, separate from upstream hashes.
    hashes["examples.json"] = (
        "23ba669fc92c7476c2f72287b7594dc412d01d84a1bad42061c24dbe812e127f"
    )
    items = {}
    with zipfile.ZipFile(archive) as z:
        for entry in z.infolist():
            path = entry.filename.replace(chr(92), "/")
            if path not in {"v1/" + name for name in hashes}:
                continue
            name = path[3:]
            if name in items or entry.file_size > 64 * 1024 * 1024:
                raise ValueError("Duplicate or oversized entry")
            data = z.read(entry)
            if hashlib.sha256(data).hexdigest() != hashes[name]:
                raise ValueError("Digest mismatch: " + name)
            items[name] = data
    if items.keys() != hashes.keys():
        raise ValueError("Missing required classifier files")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Preserve the current model. Choose a clean checkout.")
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        stage = Path(folder) / "v1"
        stage.mkdir(mode=0o700)
        for name, data in items.items():
            (stage / name).write_bytes(data)
        stage.rename(destination)
    print("Restored six verified classifier files plus the pinned examples fixture.")


if __name__ == "__main__":
    restore(sys.argv[1], FOLDER)

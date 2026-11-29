"""Isolated blob store. Holds ONLY ciphertext, named by random UUIDs.
No filenames, owners or document IDs ever touch the filesystem."""
import os
import re
import uuid

_BLOB_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


class BlobStore:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, mode=0o700, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass

    def _path(self, blob_id: str) -> str:
        # Strict allow-list on the identifier prevents path traversal.
        if not _BLOB_RE.match(blob_id):
            raise ValueError("invalid blob id")
        return os.path.join(self.root, f"{blob_id}.bin")

    @staticmethod
    def new_id() -> str:
        return str(uuid.uuid4())

    def write(self, blob_id: str, data: bytes):
        path = self._path(blob_id)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)  # atomic rename

    def read(self, blob_id: str) -> bytes:
        with open(self._path(blob_id), "rb") as fh:
            return fh.read()

    def exists(self, blob_id: str) -> bool:
        return os.path.exists(self._path(blob_id))

    def delete(self, blob_id: str):
        try:
            os.remove(self._path(blob_id))
        except FileNotFoundError:
            pass

    def list_ids(self):
        for name in os.listdir(self.root):
            if name.endswith(".bin"):
                yield name[:-4]

"""Durable, user-only runtime sessions for the safe-fix CLI."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from safe_fix_engine import LimitExceededError, MAX_JSON_BYTES


_SESSION_ID_RE = re.compile(r"[0-9a-f]{64}")
_RUNTIME_ROOT_PREFIX = "b2b-case-review-runtime"
_SESSION_FILE = "session.json"
_ARTIFACT_FILES = {
    "source_snapshot": "source-snapshot.json",
    "locate_result": "locate-result.json",
    "preview_result": "preview-result.json",
    "render_preview_result": "render-preview-result.json",
    "approval_result": "approve-result.json",
    "apply_result": "apply-result.json",
}
_SESSION_STATUSES = frozenset(
    {"ACTIVE", "WAITING_CONFIRMATION", "APPROVED", "TERMINAL"}
)
SESSION_TTL_SECONDS = 24 * 60 * 60


class RuntimeSessionError(ValueError):
    """Base error for session lifecycle failures."""

    code = "RUNTIME_SESSION_ERROR"


class InvalidSessionIdError(RuntimeSessionError):
    """Raised when a caller supplies a non-canonical session ID."""

    code = "INVALID_SESSION_ID"


class SessionNotFoundError(RuntimeSessionError):
    """Raised when the requested runtime session no longer exists."""

    code = "SESSION_NOT_FOUND"


class SessionSecurityError(RuntimeSessionError):
    """Raised when a runtime path is not owned and isolated as required."""

    code = "SESSION_SECURITY_ERROR"


class InvalidSessionStateError(RuntimeSessionError):
    """Raised when a command is not valid in the durable session state."""

    code = "INVALID_SESSION_STATE"


class SessionArtifactError(RuntimeSessionError):
    """Raised when a bound runtime artifact is missing or has changed."""

    code = "SESSION_ARTIFACT_ERROR"


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _canonical_json(value: Mapping[str, object]) -> bytes:
    encoder = json.JSONEncoder(
        allow_nan=False,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    chunks: list[bytes] = []
    encoded_size = 0
    for chunk in encoder.iterencode(value):
        encoded_chunk = chunk.encode("utf-8")
        encoded_size += len(encoded_chunk)
        if encoded_size + 1 > MAX_JSON_BYTES:
            raise LimitExceededError(
                "session.artifact.json_bytes",
                MAX_JSON_BYTES,
                encoded_size + 1,
                "bytes",
            )
        chunks.append(encoded_chunk)
    chunks.append(b"\n")
    return b"".join(chunks)


def _digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


class RuntimeSessionStore:
    """Persist workflow artifacts below one fixed per-user runtime root."""

    def __init__(self, schema_version: str) -> None:
        self.schema_version = schema_version
        self.root = self._runtime_root()

    @staticmethod
    def _runtime_root() -> Path:
        uid = getattr(os, "getuid", lambda: None)()
        user_suffix = str(uid) if uid is not None else "current-user"
        if os.name == "posix":
            # Do not trust TMPDIR: it can be relative or point at the current
            # repository/source directory.  /tmp is resolved to the platform's
            # canonical system temporary root (for example /private/tmp on
            # macOS) and the per-user child is then locked to mode 0700.
            temp_parent = Path("/tmp")
        else:
            temp_parent = Path(tempfile.gettempdir())
        try:
            resolved_parent = temp_parent.resolve(strict=True)
        except OSError as exc:
            raise SessionSecurityError(
                "cannot resolve the trusted system temporary directory"
            ) from exc
        if not resolved_parent.is_absolute() or not resolved_parent.is_dir():
            raise SessionSecurityError(
                "trusted system temporary directory is unavailable"
            )
        return resolved_parent / f"{_RUNTIME_ROOT_PREFIX}-{user_suffix}"

    def init(self) -> dict[str, object]:
        root = self._ensure_root()
        for _ in range(8):
            session_id = secrets.token_hex(32)
            session_dir = root / f"session-{session_id}"
            try:
                session_dir.mkdir(mode=0o700)
            except FileExistsError:
                continue
            self._assert_secure_directory(session_dir, "runtime session")
            now = _utc_now()
            metadata: dict[str, object] = {
                "schema_version": self.schema_version,
                "runtime_session_id": session_id,
                "status": "ACTIVE",
                "created_at": now,
                "updated_at": now,
                "artifacts": {},
            }
            self._write_mapping(session_dir / _SESSION_FILE, metadata)
            return dict(metadata)
        raise RuntimeSessionError("could not allocate a runtime session")

    def status(self, session_id: str) -> dict[str, object]:
        _, metadata = self._load_metadata(session_id)
        return dict(metadata)

    def require_status(
        self,
        session_id: str,
        expected: str | tuple[str, ...],
    ) -> dict[str, object]:
        metadata = self.status(session_id)
        expected_values = (expected,) if isinstance(expected, str) else expected
        if metadata["status"] not in expected_values:
            joined = ", ".join(expected_values)
            raise InvalidSessionStateError(
                f"runtime session must be in {joined}; "
                f"current status is {metadata['status']}"
            )
        return metadata

    def record_artifact(
        self,
        session_id: str,
        artifact_name: str,
        value: Mapping[str, object],
        *,
        expected_status: str | tuple[str, ...],
        next_status: str,
    ) -> dict[str, object]:
        if artifact_name not in _ARTIFACT_FILES:
            raise SessionArtifactError(
                f"unsupported runtime artifact: {artifact_name}"
            )
        if next_status not in _SESSION_STATUSES:
            raise InvalidSessionStateError(
                f"unsupported runtime session status: {next_status}"
            )

        session_dir, metadata = self._load_metadata(session_id)
        expected_values = (
            (expected_status,)
            if isinstance(expected_status, str)
            else expected_status
        )
        if metadata["status"] not in expected_values:
            joined = ", ".join(expected_values)
            raise InvalidSessionStateError(
                f"runtime session must be in {joined}; "
                f"current status is {metadata['status']}"
            )

        artifact_path = session_dir / _ARTIFACT_FILES[artifact_name]
        data = _canonical_json(value)
        self._atomic_write(artifact_path, data)
        artifacts = dict(metadata["artifacts"])
        artifacts[artifact_name] = _digest(data)
        metadata.update(
            {
                "status": next_status,
                "updated_at": _utc_now(),
                "artifacts": artifacts,
            }
        )
        self._write_mapping(session_dir / _SESSION_FILE, metadata)
        return dict(metadata)

    def read_artifact(
        self,
        session_id: str,
        artifact_name: str,
    ) -> dict[str, object]:
        if artifact_name not in _ARTIFACT_FILES:
            raise SessionArtifactError(
                f"unsupported runtime artifact: {artifact_name}"
            )
        session_dir, metadata = self._load_metadata(session_id)
        expected_digest = metadata["artifacts"].get(artifact_name)
        if not isinstance(expected_digest, str):
            raise SessionArtifactError(
                f"runtime session has no {artifact_name} artifact"
            )
        artifact_path = session_dir / _ARTIFACT_FILES[artifact_name]
        data = self._read_regular_file(artifact_path, artifact_name)
        if _digest(data) != expected_digest:
            raise SessionArtifactError(
                f"runtime {artifact_name} artifact changed after it was bound"
            )
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SessionArtifactError(
                f"runtime {artifact_name} artifact is not canonical JSON"
            ) from exc
        if not isinstance(value, dict):
            raise SessionArtifactError(
                f"runtime {artifact_name} artifact must be a JSON object"
            )
        if _canonical_json(value) != data:
            raise SessionArtifactError(
                f"runtime {artifact_name} artifact is not canonical"
            )
        return value

    def cleanup(self, session_id: str) -> dict[str, object]:
        session_dir, metadata = self._load_metadata(session_id)
        cleaned_at = _utc_now()
        shutil.rmtree(session_dir)
        return {
            "schema_version": self.schema_version,
            "runtime_session_id": session_id,
            "status": "CLEANED",
            "previous_status": metadata["status"],
            "cleaned_at": cleaned_at,
        }

    def _ensure_root(self) -> Path:
        root = self.root
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise SessionSecurityError(
                "cannot create the user-only runtime root"
            ) from exc
        self._assert_secure_directory(root, "runtime root")
        return root

    def _session_dir(self, session_id: str) -> Path:
        if not isinstance(session_id, str) or not _SESSION_ID_RE.fullmatch(
            session_id
        ):
            raise InvalidSessionIdError(
                "runtime_session_id must be 64 lowercase hexadecimal characters"
            )
        return self._ensure_root() / f"session-{session_id}"

    def _load_metadata(
        self,
        session_id: str,
    ) -> tuple[Path, dict[str, object]]:
        session_dir = self._session_dir(session_id)
        try:
            self._assert_secure_directory(session_dir, "runtime session")
        except FileNotFoundError as exc:
            raise SessionNotFoundError(
                "runtime session not found; create a new preview and request "
                "new confirmation"
            ) from exc
        data = self._read_regular_file(
            session_dir / _SESSION_FILE,
            "session metadata",
        )
        try:
            metadata = json.loads(data.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SessionArtifactError(
                "runtime session metadata is not valid JSON"
            ) from exc
        self._validate_metadata(metadata, session_id)
        if self._is_expired(metadata):
            shutil.rmtree(session_dir)
            raise SessionNotFoundError(
                "runtime session expired and was removed; create a new "
                "preview and request new confirmation"
            )
        return session_dir, metadata

    @staticmethod
    def _is_expired(metadata: Mapping[str, object]) -> bool:
        updated_at = metadata.get("updated_at")
        assert isinstance(updated_at, str)
        try:
            updated = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise SessionArtifactError(
                "runtime session timestamp is invalid"
            ) from exc
        if updated.tzinfo is None:
            raise SessionArtifactError(
                "runtime session timestamp must include a timezone"
            )
        age_seconds = (datetime.now(timezone.utc) - updated).total_seconds()
        return age_seconds > SESSION_TTL_SECONDS

    def _validate_metadata(self, value: object, session_id: str) -> None:
        if not isinstance(value, dict):
            raise SessionArtifactError(
                "runtime session metadata must be a JSON object"
            )
        required = {
            "schema_version",
            "runtime_session_id",
            "status",
            "created_at",
            "updated_at",
            "artifacts",
        }
        if set(value) != required:
            raise SessionArtifactError(
                "runtime session metadata has an invalid contract"
            )
        if value["schema_version"] != self.schema_version:
            raise SessionArtifactError(
                "runtime session schema version does not match this CLI"
            )
        if value["runtime_session_id"] != session_id:
            raise SessionArtifactError("runtime session ID binding changed")
        if value["status"] not in _SESSION_STATUSES:
            raise SessionArtifactError("runtime session status is invalid")
        if not isinstance(value["created_at"], str) or not isinstance(
            value["updated_at"], str
        ):
            raise SessionArtifactError(
                "runtime session timestamps must be strings"
            )
        artifacts = value["artifacts"]
        if not isinstance(artifacts, dict):
            raise SessionArtifactError(
                "runtime session artifacts must be an object"
            )
        if set(artifacts) - set(_ARTIFACT_FILES):
            raise SessionArtifactError(
                "runtime session contains an unknown artifact"
            )
        if any(
            not isinstance(name, str)
            or not isinstance(digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            for name, digest in artifacts.items()
        ):
            raise SessionArtifactError(
                "runtime session artifact manifest is invalid"
            )

    @staticmethod
    def _assert_secure_directory(path: Path, label: str) -> None:
        metadata = path.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            raise SessionSecurityError(f"{label} must be a real directory")
        uid = getattr(os, "getuid", lambda: None)()
        if uid is not None and metadata.st_uid != uid:
            raise SessionSecurityError(f"{label} must be owned by current user")
        if stat.S_IMODE(metadata.st_mode) != 0o700:
            raise SessionSecurityError(f"{label} permissions must be 0700")

    @staticmethod
    def _read_regular_file(path: Path, label: str) -> bytes:
        try:
            metadata = path.lstat()
        except FileNotFoundError as exc:
            raise SessionArtifactError(f"{label} is missing") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise SessionSecurityError(f"{label} must be a regular file")
        uid = getattr(os, "getuid", lambda: None)()
        if uid is not None and metadata.st_uid != uid:
            raise SessionSecurityError(f"{label} must be owned by current user")
        if stat.S_IMODE(metadata.st_mode) & 0o077:
            raise SessionSecurityError(
                f"{label} must not be accessible by group or other users"
            )
        try:
            with path.open("rb") as handle:
                data = handle.read(MAX_JSON_BYTES + 1)
        except OSError as exc:
            raise SessionArtifactError(f"cannot read {label}") from exc
        if len(data) > MAX_JSON_BYTES:
            raise LimitExceededError(
                f"session.{label}.json_bytes",
                MAX_JSON_BYTES,
                len(data),
                "bytes",
            )
        return data

    def _write_mapping(
        self,
        path: Path,
        value: Mapping[str, object],
    ) -> None:
        self._atomic_write(path, _canonical_json(value))

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        temporary_path = path.with_name(
            f".{path.name}.{secrets.token_hex(8)}.tmp"
        )
        descriptor: int | None = None
        try:
            descriptor = os.open(
                temporary_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, path)
        except OSError as exc:
            raise SessionArtifactError(
                f"cannot persist runtime artifact {path.name}"
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

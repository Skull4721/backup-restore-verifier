"""Streaming AES-256-GCM encryption for backup artifacts.

File format (all integers big-endian)::

    header:
        magic        4 bytes   b"BRV1"
        version      1 byte    0x01
        key_id_len   1 byte
        key_id       key_id_len bytes (ASCII)
        nonce_prefix 7 bytes   random per file
        chunk_size   4 bytes
    chunks, repeated:
        length       4 bytes   length of ciphertext+tag that follows
        ciphertext   length bytes (AES-GCM output, 16-byte tag included)

Each chunk is sealed with nonce = nonce_prefix || counter (4 bytes) || final flag (1 byte)
and the full header as associated data. That gives us:

* tamper detection for every byte (GCM tag per chunk, header bound as AAD),
* detection of reordered or dropped chunks (counter is part of the nonce),
* detection of truncation (the last chunk must carry the final flag),
* constant memory use regardless of artifact size.

The key ID in the header is what makes key rotation work: new backups use the active
key, while old backups are still decrypted with whichever key they name.
"""

from __future__ import annotations

import base64
import binascii
import os
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"BRV1"
FORMAT_VERSION = 1
NONCE_PREFIX_LEN = 7
TAG_LEN = 16
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
KEY_LEN = 32


class CryptoError(Exception):
    """Raised when an artifact cannot be decrypted or authenticated."""


class KeyConfigError(CryptoError):
    """Raised for missing or malformed keys."""


@dataclass(frozen=True)
class Keyring:
    """A set of named 256-bit keys plus the ID of the key used for new backups."""

    keys: Mapping[str, bytes]
    active_key_id: str

    def __post_init__(self) -> None:
        if not self.keys:
            raise KeyConfigError("no encryption keys configured")
        if self.active_key_id not in self.keys:
            raise KeyConfigError(f"active key id {self.active_key_id!r} is not in the keyring")
        for key_id, key in self.keys.items():
            _validate_key_id(key_id)
            if len(key) != KEY_LEN:
                raise KeyConfigError(f"key {key_id!r} must be {KEY_LEN} bytes, got {len(key)}")

    @property
    def active_key(self) -> bytes:
        return self.keys[self.active_key_id]

    def get(self, key_id: str) -> bytes:
        try:
            return self.keys[key_id]
        except KeyError:
            raise KeyConfigError(
                f"artifact was encrypted with key {key_id!r}, which is not in the keyring; "
                "add the old key back (rotation keeps old keys for decryption)"
            ) from None


def _validate_key_id(key_id: str) -> None:
    if not key_id or not key_id.isascii() or len(key_id) > 64:
        raise KeyConfigError("key id must be 1-64 characters")
    if not all(c.isalnum() or c in "-_." for c in key_id):
        raise KeyConfigError(f"key id {key_id!r} may only contain letters, digits, '-', '_', '.'")


def generate_key() -> str:
    """Return a new random 256-bit key, base64 encoded."""
    return base64.b64encode(os.urandom(KEY_LEN)).decode("ascii")


def decode_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyConfigError("key is not valid base64") from exc
    if len(raw) != KEY_LEN:
        raise KeyConfigError(f"key must decode to {KEY_LEN} bytes, got {len(raw)}")
    return raw


def parse_keys(spec: str) -> dict[str, bytes]:
    """Parse ``id:base64key`` entries separated by commas or newlines.

    Blank lines and lines starting with ``#`` are ignored, so the same parser reads both
    the ``BRV_KEYS`` environment variable and a key file.
    """
    keys: dict[str, bytes] = {}
    for raw_entry in spec.replace(",", "\n").splitlines():
        entry = raw_entry.strip()
        if not entry or entry.startswith("#"):
            continue
        key_id, sep, value = entry.partition(":")
        if not sep:
            raise KeyConfigError("key entries must look like 'key-id:base64key'")
        key_id = key_id.strip()
        _validate_key_id(key_id)
        if key_id in keys:
            raise KeyConfigError(f"duplicate key id {key_id!r}")
        keys[key_id] = decode_key(value)
    return keys


def _build_header(key_id: str, nonce_prefix: bytes, chunk_size: int) -> bytes:
    kid = key_id.encode("ascii")
    return (
        MAGIC
        + bytes([FORMAT_VERSION, len(kid)])
        + kid
        + nonce_prefix
        + struct.pack(">I", chunk_size)
    )


def _nonce(prefix: bytes, counter: int, final: bool) -> bytes:
    if counter > 0xFFFFFFFF:
        raise CryptoError("artifact too large for this format (chunk counter overflow)")
    return prefix + struct.pack(">IB", counter, 1 if final else 0)


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise CryptoError("unexpected end of encrypted data (truncated artifact)")
    return data


def encrypt_stream(
    src: BinaryIO, dst: BinaryIO, keyring: Keyring, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> str:
    """Encrypt ``src`` into ``dst`` with the active key. Returns the key ID used."""
    if not 0 < chunk_size <= MAX_CHUNK_SIZE:
        raise CryptoError("invalid chunk size")
    nonce_prefix = os.urandom(NONCE_PREFIX_LEN)
    header = _build_header(keyring.active_key_id, nonce_prefix, chunk_size)
    aead = AESGCM(keyring.active_key)
    dst.write(header)

    counter = 0
    current = src.read(chunk_size)
    while True:
        following = src.read(chunk_size) if len(current) == chunk_size else b""
        final = not following
        sealed = aead.encrypt(_nonce(nonce_prefix, counter, final), current, header)
        dst.write(struct.pack(">I", len(sealed)))
        dst.write(sealed)
        if final:
            return keyring.active_key_id
        counter += 1
        current = following


def read_header(src: BinaryIO) -> tuple[bytes, str, bytes, int]:
    """Read and validate a header. Returns (raw_header, key_id, nonce_prefix, chunk_size)."""
    magic = src.read(len(MAGIC))
    if magic != MAGIC:
        raise CryptoError("not a brv encrypted artifact (bad magic)")
    version, kid_len = _read_exact(src, 2)
    if version != FORMAT_VERSION:
        raise CryptoError(f"unsupported artifact format version {version}")
    kid_raw = _read_exact(src, kid_len)
    try:
        key_id = kid_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CryptoError("corrupt header (key id)") from exc
    nonce_prefix = _read_exact(src, NONCE_PREFIX_LEN)
    (chunk_size,) = struct.unpack(">I", _read_exact(src, 4))
    if not 0 < chunk_size <= MAX_CHUNK_SIZE:
        raise CryptoError("corrupt header (chunk size)")
    header = (
        magic + bytes([version, kid_len]) + kid_raw + nonce_prefix + struct.pack(">I", chunk_size)
    )
    return header, key_id, nonce_prefix, chunk_size


def decrypt_stream(src: BinaryIO, dst: BinaryIO, keyring: Keyring) -> str:
    """Decrypt and authenticate ``src`` into ``dst``. Returns the key ID that was used.

    Raises CryptoError on any tampering, truncation, trailing data or wrong key. Callers
    must treat ``dst`` as garbage if this raises.
    """
    header, key_id, nonce_prefix, chunk_size = read_header(src)
    aead = AESGCM(keyring.get(key_id))
    counter = 0
    while True:
        length_raw = src.read(4)
        if len(length_raw) != 4:
            raise CryptoError("unexpected end of encrypted data (truncated artifact)")
        (length,) = struct.unpack(">I", length_raw)
        if not TAG_LEN <= length <= chunk_size + TAG_LEN:
            raise CryptoError(f"corrupt chunk length in chunk {counter}")
        sealed = _read_exact(src, length)
        plaintext = None
        for final in (False, True):
            try:
                plaintext = aead.decrypt(_nonce(nonce_prefix, counter, final), sealed, header)
            except InvalidTag:
                continue
            break
        if plaintext is None:
            raise CryptoError(
                f"authentication failed in chunk {counter}: data was modified or the key is wrong"
            )
        dst.write(plaintext)
        if final:
            if src.read(1):
                raise CryptoError("unexpected data after the final chunk")
            return key_id
        counter += 1


def encrypt_file(src: Path, dst: Path, keyring: Keyring) -> str:
    with src.open("rb") as fin, dst.open("wb") as fout:
        return encrypt_stream(fin, fout, keyring)


def decrypt_file(src: Path, dst: Path, keyring: Keyring) -> str:
    try:
        with src.open("rb") as fin, dst.open("wb") as fout:
            return decrypt_stream(fin, fout, keyring)
    except CryptoError:
        dst.unlink(missing_ok=True)
        raise


def _manifest_mac_key(key: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"brv manifest hmac v1"
    ).derive(key)


def sign(data: bytes, key: bytes) -> str:
    """HMAC-SHA256 over ``data`` with a subkey derived from ``key`` (hex encoded)."""
    mac = HMAC(_manifest_mac_key(key), hashes.SHA256())
    mac.update(data)
    return mac.finalize().hex()


def verify_signature(data: bytes, key: bytes, signature: str) -> bool:
    mac = HMAC(_manifest_mac_key(key), hashes.SHA256())
    mac.update(data)
    try:
        mac.verify(bytes.fromhex(signature))
    except (ValueError, InvalidSignature):
        return False
    return True

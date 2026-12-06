from __future__ import annotations

import io
import os
import struct

import pytest

from brv.crypto import (
    MAGIC,
    CryptoError,
    KeyConfigError,
    Keyring,
    decode_key,
    decrypt_file,
    decrypt_stream,
    encrypt_file,
    encrypt_stream,
    generate_key,
    parse_keys,
    read_header,
    sign,
    verify_signature,
)

CHUNK = 64


def encrypt(data: bytes, keyring: Keyring, chunk: int = CHUNK) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, keyring, chunk_size=chunk)
    return out.getvalue()


def decrypt(blob: bytes, keyring: Keyring) -> bytes:
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, keyring)
    return out.getvalue()


def chunk_offsets(blob: bytes) -> list[tuple[int, int]]:
    """(offset of length prefix, length) for every chunk."""
    stream = io.BytesIO(blob)
    read_header(stream)
    offsets = []
    while True:
        pos = stream.tell()
        raw = stream.read(4)
        if not raw:
            return offsets
        (length,) = struct.unpack(">I", raw)
        offsets.append((pos, length))
        stream.seek(length, io.SEEK_CUR)


@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 5 * CHUNK + 7])
def test_round_trip_sizes(keyring: Keyring, size: int) -> None:
    data = os.urandom(size)
    blob = encrypt(data, keyring)
    assert blob.startswith(MAGIC)
    assert data not in blob or size < 8  # short inputs can appear by chance
    assert decrypt(blob, keyring) == data


def test_round_trip_default_chunk_size_file(tmp_path, keyring: Keyring) -> None:
    src, enc, out = tmp_path / "a", tmp_path / "a.enc", tmp_path / "a.out"
    src.write_bytes(os.urandom(2 * 1024 * 1024 + 5))
    assert encrypt_file(src, enc, keyring) == "k1"
    assert decrypt_file(enc, out, keyring) == "k1"
    assert out.read_bytes() == src.read_bytes()


def test_same_plaintext_encrypts_differently(keyring: Keyring) -> None:
    assert encrypt(b"same", keyring) != encrypt(b"same", keyring)


def test_every_byte_flip_is_detected(keyring: Keyring) -> None:
    blob = encrypt(os.urandom(2 * CHUNK + 10), keyring)
    for i in range(len(blob)):
        tampered = bytearray(blob)
        tampered[i] ^= 0x01
        with pytest.raises(CryptoError):
            decrypt(bytes(tampered), keyring)


def test_truncation_dropping_final_chunk_is_detected(keyring: Keyring) -> None:
    blob = encrypt(os.urandom(3 * CHUNK), keyring)
    last_offset, _ = chunk_offsets(blob)[-1]
    with pytest.raises(CryptoError, match="truncated"):
        decrypt(blob[:last_offset], keyring)


def test_truncation_mid_chunk_is_detected(keyring: Keyring) -> None:
    blob = encrypt(os.urandom(3 * CHUNK), keyring)
    with pytest.raises(CryptoError, match="truncated"):
        decrypt(blob[:-5], keyring)


def test_trailing_data_is_detected(keyring: Keyring) -> None:
    blob = encrypt(b"hello", keyring)
    with pytest.raises(CryptoError, match="after the final chunk"):
        decrypt(blob + b"x", keyring)


def test_reordered_chunks_are_detected(keyring: Keyring) -> None:
    blob = encrypt(os.urandom(3 * CHUNK), keyring)
    (o1, l1), (o2, l2), _ = chunk_offsets(blob)
    first, second = blob[o1 : o1 + 4 + l1], blob[o2 : o2 + 4 + l2]
    swapped = blob[:o1] + second + first + blob[o2 + 4 + l2 :]
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(swapped, keyring)


def test_wrong_key_with_same_id_fails(keyring: Keyring) -> None:
    blob = encrypt(b"secret", keyring)
    other = Keyring(keys={"k1": os.urandom(32)}, active_key_id="k1")
    with pytest.raises(CryptoError, match="authentication failed"):
        decrypt(blob, other)


def test_key_rotation_old_backups_still_decrypt(keyring: Keyring) -> None:
    old_blob = encrypt(b"made with k1", keyring)
    rotated = Keyring(keys=keyring.keys, active_key_id="k2")
    new_blob = encrypt(b"made with k2", rotated)
    _, key_id, _, _ = read_header(io.BytesIO(new_blob))
    assert key_id == "k2"
    assert decrypt(old_blob, rotated) == b"made with k1"
    assert decrypt(new_blob, rotated) == b"made with k2"


def test_missing_key_gives_actionable_error(keyring: Keyring) -> None:
    blob = encrypt(b"x", keyring)
    only_k2 = Keyring(keys={"k2": keyring.keys["k2"]}, active_key_id="k2")
    with pytest.raises(KeyConfigError, match="'k1', which is not in the keyring"):
        decrypt(blob, only_k2)


def test_bad_magic_and_version(keyring: Keyring) -> None:
    with pytest.raises(CryptoError, match="bad magic"):
        decrypt(b"PK\x03\x04 zip file", keyring)
    blob = bytearray(encrypt(b"x", keyring))
    blob[4] = 99
    with pytest.raises(CryptoError, match="version 99"):
        decrypt(bytes(blob), keyring)


def test_decrypt_file_removes_partial_output(tmp_path, keyring: Keyring) -> None:
    enc, out = tmp_path / "x.enc", tmp_path / "x"
    enc.write_bytes(encrypt(os.urandom(200), keyring)[:-3])
    with pytest.raises(CryptoError):
        decrypt_file(enc, out, keyring)
    assert not out.exists()


def test_invalid_chunk_size(keyring: Keyring) -> None:
    with pytest.raises(CryptoError):
        encrypt(b"x", keyring, chunk=0)


def test_parse_keys_formats() -> None:
    k1, k2 = generate_key(), generate_key()
    keys = parse_keys(f"# comment\nk1:{k1}\n\n k2 : {k2} ")
    assert list(keys) == ["k1", "k2"]
    assert parse_keys(f"a:{k1},b:{k2}").keys() == {"a", "b"}


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ("nocolon", "key-id:base64key"),
        ("k1:not-base64!!", "not valid base64"),
        ("k1:" + "QUJD", "32 bytes"),
        ("bad id:" + "A" * 44, "may only contain"),
    ],
)
def test_parse_keys_errors(spec: str, message: str) -> None:
    with pytest.raises(KeyConfigError, match=message):
        parse_keys(spec)


def test_parse_keys_duplicate() -> None:
    key = generate_key()
    with pytest.raises(KeyConfigError, match="duplicate"):
        parse_keys(f"a:{key},a:{key}")


def test_keyring_validation() -> None:
    with pytest.raises(KeyConfigError, match="no encryption keys"):
        Keyring(keys={}, active_key_id="a")
    with pytest.raises(KeyConfigError, match="not in the keyring"):
        Keyring(keys={"a": os.urandom(32)}, active_key_id="b")
    with pytest.raises(KeyConfigError, match="32 bytes"):
        Keyring(keys={"a": b"short"}, active_key_id="a")
    assert len(decode_key(generate_key())) == 32


def test_sign_and_verify() -> None:
    key = os.urandom(32)
    sig = sign(b"payload", key)
    assert verify_signature(b"payload", key, sig)
    assert not verify_signature(b"payload!", key, sig)
    assert not verify_signature(b"payload", os.urandom(32), sig)
    assert not verify_signature(b"payload", key, "zz-not-hex")

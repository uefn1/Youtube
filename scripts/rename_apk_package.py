#!/usr/bin/env python3
import hashlib
import struct
import zlib
import zipfile
from pathlib import Path

OLD = "com.google.android.youtube"
NEW = "com.google.android.youtub3"
assert len(OLD.encode()) == len(NEW.encode())


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def read_uleb(data, offset):
    value = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


def parse_string_pool(data):
    pos = 8
    while pos < len(data):
        chunk_type = u16(data, pos)
        header_size = u16(data, pos + 2)
        chunk_size = u32(data, pos + 4)
        if chunk_type == 0x0001:
            count = u32(data, pos + 8)
            flags = u32(data, pos + 16)
            strings_start = u32(data, pos + 20)
            utf8 = bool(flags & 0x100)
            offsets = [u32(data, pos + header_size + i * 4) for i in range(count)]
            entries = []
            for relative in offsets:
                cursor = pos + strings_start + relative
                if utf8:
                    _, cursor = read_uleb(data, cursor)
                    length, cursor = read_uleb(data, cursor)
                    raw = data[cursor:cursor + length]
                    value = raw.decode("utf-8")
                else:
                    length = u16(data, cursor)
                    cursor += 2
                    if length & 0x8000:
                        length = ((length & 0x7fff) << 16) | u16(data, cursor)
                        cursor += 2
                    raw = data[cursor:cursor + 2 * length]
                    value = raw.decode("utf-16le")
                entries.append((value, cursor, len(raw), utf8))
            return entries
        pos += chunk_size
    raise SystemExit("AndroidManifest string pool not found")


def patch_manifest(data):
    result = bytearray(data)
    entries = parse_string_pool(result)
    values = [item[0] for item in entries]
    changes = {}
    permission_tags = {
        "permission", "uses-permission", "uses-permission-sdk-23",
        "permission-group", "permission-tree"
    }
    pos = 8
    while pos < len(result):
        chunk_type = u16(result, pos)
        chunk_size = u32(result, pos + 4)
        if chunk_type == 0x0102:
            ext = pos + 16
            tag = values[u32(result, ext + 4)]
            attribute_start = u16(result, ext + 8)
            attribute_size = u16(result, ext + 10)
            attribute_count = u16(result, ext + 12)
            for index in range(attribute_count):
                attr = ext + attribute_start + index * attribute_size
                name = values[u32(result, attr + 4)]
                raw_index = u32(result, attr + 8)
                value_type = result[attr + 15]
                typed_index = u32(result, attr + 16)
                value_index = raw_index if raw_index != 0xffffffff else (
                    typed_index if value_type == 3 else 0xffffffff
                )
                if value_index == 0xffffffff:
                    continue
                value = values[value_index]
                replacement = None
                if tag == "manifest" and name == "package" and value == OLD:
                    replacement = NEW
                elif tag in permission_tags and name == "name" and (
                    value.startswith(OLD + ".permission.")
                    or value == OLD + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
                ):
                    replacement = NEW + value[len(OLD):]
                elif tag == "provider" and name == "authorities":
                    parts = value.split(";")
                    updated = [
                        NEW + part[len(OLD):] if part.startswith(OLD) else part
                        for part in parts
                    ]
                    if updated != parts:
                        replacement = ";".join(updated)
                elif name in ("permission", "readPermission", "writePermission") and (
                    value.startswith(OLD + ".permission.")
                    or value == OLD + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
                ):
                    replacement = NEW + value[len(OLD):]
                if replacement is not None:
                    if len(replacement.encode()) != len(value.encode()):
                        raise SystemExit("Package replacement must preserve string length")
                    changes[value_index] = replacement
        pos += chunk_size

    if not any(values[i] == OLD and value == NEW for i, value in changes.items()):
        raise SystemExit("Manifest package attribute was not found")
    mapping = {values[i]: value for i, value in changes.items()}
    for index, replacement in changes.items():
        _, offset, length, utf8 = entries[index]
        encoded = replacement.encode("utf-8" if utf8 else "utf-16le")
        if len(encoded) != length:
            raise SystemExit("String-pool entry length changed")
        result[offset:offset + length] = encoded
    return bytes(result), mapping


def patch_dex(data, mapping):
    result = bytearray(data)
    if result[:4] != b"dex\n":
        raise SystemExit("Unexpected DEX header")
    string_count, string_ids_offset = struct.unpack_from("<II", result, 56)
    changes = 0
    for index in range(string_count):
        offset = u32(result, string_ids_offset + index * 4)
        _, cursor = read_uleb(result, offset)
        end = result.index(0, cursor)
        try:
            value = bytes(result[cursor:end]).decode("utf-8")
        except UnicodeDecodeError:
            continue
        if value in mapping:
            replacement = mapping[value].encode("utf-8")
            if len(replacement) != end - cursor:
                raise SystemExit("DEX string length changed")
            result[cursor:end] = replacement
            changes += 1
    if changes:
        result[12:32] = hashlib.sha1(result[32:]).digest()
        struct.pack_into("<I", result, 8, zlib.adler32(result[12:]) & 0xffffffff)
    return bytes(result), changes


def main(apk_path):
    source = Path(apk_path)
    temporary = source.with_name(source.stem + "-renamed-unsigned.apk")
    mapping = {}
    changed_dex = {}
    with zipfile.ZipFile(source, "r") as original, zipfile.ZipFile(
        temporary, "w", allowZip64=True
    ) as rebuilt:
        for entry in original.infolist():
            name = entry.filename
            upper = name.upper()
            base = upper.rsplit("/", 1)[-1]
            if upper.startswith("META-INF/") and (
                base == "MANIFEST.MF" or base.endswith((".SF", ".RSA", ".DSA", ".EC"))
            ):
                continue
            data = original.read(entry)
            if name == "AndroidManifest.xml":
                data, mapping = patch_manifest(data)
            elif name.endswith(".dex"):
                data, count = patch_dex(data, mapping)
                if count:
                    changed_dex[name] = count
            rebuilt.writestr(entry, data)

    with zipfile.ZipFile(temporary, "r") as apk:
        if apk.testzip() is not None:
            raise SystemExit("APK ZIP integrity check failed")
        manifest_values = [
            item[0] for item in parse_string_pool(apk.read("AndroidManifest.xml"))
        ]
        if NEW not in manifest_values:
            raise SystemExit("New package ID missing from binary manifest")
        if not any(value.startswith(OLD + ".") for value in manifest_values):
            raise SystemExit("Original component class names were not preserved")
        for authority in (
            "fileprovider", "SuggestionProvider", "chime_sdk_file_provider",
            "photopicker_images", "lifecycle-trojan"
        ):
            if OLD + "." + authority in manifest_values:
                raise SystemExit(f"Old provider authority remains: {authority}")
            if NEW + "." + authority not in manifest_values:
                raise SystemExit(f"Renamed provider authority missing: {authority}")
        if "classes6.dex" not in changed_dex:
            raise SystemExit("classes6.dex provider/package constants were not updated")

    temporary.replace(source)
    print(f"Changed package ID {OLD} -> {NEW}")
    print(f"Changed manifest authorities and permissions: {mapping}")
    print(f"Recomputed DEX signatures/checksums: {changed_dex}")


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("Usage: rename_apk_package.py <unsigned.apk>")
    main(sys.argv[1])

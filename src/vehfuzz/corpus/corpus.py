from __future__ import annotations

import csv
import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from vehfuzz.config.config import resolve_path
from vehfuzz.core.plugins import Message


@dataclass(frozen=True)
class PcapGlobalHeader:
    endianness: str  # "<" little, ">" big
    ts_resolution: str  # "us" | "ns"
    version_major: int
    version_minor: int
    snaplen: int
    network: int


def _iter_non_empty_lines(path: Path) -> Iterator[str]:
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            yield line


def load_seed_messages(config_dir: Path, seed_cfg: dict[str, Any]) -> list[Message]:
    seed_type = str(seed_cfg.get("type", "hex")).lower()
    path = resolve_path(config_dir, seed_cfg.get("path"))

    if seed_type == "inline_hex":
        values = seed_cfg.get("values")
        if not isinstance(values, list) or not values:
            raise ValueError("seed.inline_hex requires seed.values list")
        seeds: list[Message] = []
        for idx, item in enumerate(values):
            if not isinstance(item, str):
                raise ValueError("seed.values must be strings")
            seeds.append(Message(data=_parse_hex_line(item), meta={"seed_index": idx}))
        return seeds

    if path is None:
        raise ValueError("seed.path is required")

    if seed_type == "hex":
        return _load_hex_lines(path)
    if seed_type == "nmea":
        return _load_nmea_lines(path)
    if seed_type == "candump":
        return _load_candump(path)
    if seed_type in ("canalyzat0r_export", "canalyzat0r"):
        return _load_canalyzat0r_export(path)
    if seed_type == "pcap":
        return _load_pcap_any(path)
    if seed_type == "pcapng":
        return _load_pcapng(path)
    if seed_type == "asc":
        return _load_asc(path)
    if seed_type == "blf":
        return _load_blf(path)
    if seed_type == "csv":
        return _load_csv(path)
    if seed_type == "rinex":
        return _load_rinex_nav(path)
    if seed_type == "knowledge_package":
        return _load_knowledge_package(path, seed_cfg)

    raise ValueError(f"Unsupported seed.type: {seed_type}")


# ---------------------------------------------------------------------------
# ProtocolKnowledgePackage loader (group-1 → group-2 bridge, stage-2)
# ---------------------------------------------------------------------------
# Reads a ProtocolKnowledgePackage produced by fuzz_seed_gen:
#   <pkg>/
#     seeds/seed_index.csv          rows: seed_id, message_class_id,
#                                   payload_hex, length, grade,
#                                   representativeness, reachability,
#                                   source_sample_id, file_name, preview_file
#     seeds/<seed_id>.bin           raw payload bytes
#     templates/<class_id>.json     contains "protocol" and "direction"
#
# Selected seeds carry rich meta into vehfuzz so strategies/mutators can act
# on grade and provenance. Schema is duplicated from fuzz_seed_gen on purpose:
# vehfuzz must not import the group-1 package. Keep this file and
# src/fuzz_seed_gen/exporters/vehfuzz_config.py in sync if the schema moves.

_KNOWLEDGE_PACKAGE_GRADE_PRIORITY: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_KNOWLEDGE_PACKAGE_REQUEST_DIRECTIONS: frozenset[str] = frozenset(
    {"tester_to_ecu", "client_to_server", "request", "tx"}
)
_KNOWLEDGE_PACKAGE_RESPONSE_DIRECTIONS: frozenset[str] = frozenset(
    {"ecu_to_tester", "server_to_client", "response", "rx"}
)


def _knowledge_package_load_template(path: Path, message_class_id: str) -> dict[str, Any] | None:
    template_path = path / "templates" / f"{message_class_id}.json"
    if not template_path.exists():
        return None
    return json.loads(template_path.read_text(encoding="utf-8"))


def _knowledge_package_direction_predicate(kind: str):
    if kind == "request":
        return lambda direction: direction in _KNOWLEDGE_PACKAGE_REQUEST_DIRECTIONS
    if kind == "response":
        return lambda direction: direction in _KNOWLEDGE_PACKAGE_RESPONSE_DIRECTIONS
    if kind == "both":
        return lambda direction: True
    raise ValueError(
        f"seed.filter.direction must be one of request|response|both, got: {kind!r}"
    )


def _load_knowledge_package(path: Path, seed_cfg: dict[str, Any]) -> list[Message]:
    if not path.is_dir():
        raise ValueError(f"knowledge_package path must be a directory: {path}")

    index_path = path / "seeds" / "seed_index.csv"
    if not index_path.exists():
        raise ValueError(f"knowledge_package missing seed index: {index_path}")

    filt = seed_cfg.get("filter") or {}
    if not isinstance(filt, dict):
        raise ValueError("seed.filter must be a mapping")

    direction_kind = str(filt.get("direction") or "request").lower()
    direction_keep = _knowledge_package_direction_predicate(direction_kind)

    grades_raw = filt.get("grades")
    if grades_raw is None:
        grades_allowed = {"high", "medium"}
    else:
        if not isinstance(grades_raw, list) or not grades_raw:
            raise ValueError("seed.filter.grades must be a non-empty list")
        grades_allowed = {str(g).lower() for g in grades_raw}

    protocol_filter_raw = filt.get("protocol")
    protocol_filter = str(protocol_filter_raw).lower() if protocol_filter_raw else None

    class_whitelist_raw = filt.get("message_classes")
    class_whitelist: set[str] | None = None
    if class_whitelist_raw is not None:
        if not isinstance(class_whitelist_raw, list) or not class_whitelist_raw:
            raise ValueError("seed.filter.message_classes must be a non-empty list")
        class_whitelist = {str(c) for c in class_whitelist_raw}

    selected: list[tuple[int, str, str, dict[str, Any]]] = []
    seen_payload: set[str] = set()
    protocols_observed: set[str] = set()
    skipped_no_template = 0
    skipped_protocol = 0
    skipped_direction = 0
    skipped_grade = 0
    skipped_class = 0

    with index_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    for row in rows:
        message_class_id = row.get("message_class_id", "")
        template = _knowledge_package_load_template(path, message_class_id)
        if template is None:
            skipped_no_template += 1
            continue

        template_protocol = str(template.get("protocol", "")).lower()
        template_direction = str(template.get("direction", "")).lower()
        protocols_observed.add(template_protocol)

        if class_whitelist is not None:
            if message_class_id not in class_whitelist:
                skipped_class += 1
                continue
        else:
            if protocol_filter is not None and template_protocol != protocol_filter:
                skipped_protocol += 1
                continue
            if not direction_keep(template_direction):
                skipped_direction += 1
                continue

        grade = str(row.get("grade", "")).lower()
        if grade not in grades_allowed:
            skipped_grade += 1
            continue

        payload_hex = row.get("payload_hex", "")
        if not payload_hex or payload_hex in seen_payload:
            continue
        seen_payload.add(payload_hex)

        selected.append(
            (
                _KNOWLEDGE_PACKAGE_GRADE_PRIORITY.get(grade, len(_KNOWLEDGE_PACKAGE_GRADE_PRIORITY)),
                message_class_id,
                row.get("seed_id", ""),
                {
                    "row": row,
                    "template_protocol": template.get("protocol"),
                    "template_direction": template.get("direction"),
                    "grade": grade,
                },
            )
        )

    if protocol_filter is None and class_whitelist is None and len(protocols_observed) > 1:
        raise ValueError(
            "knowledge_package contains multiple protocols "
            f"({sorted(p for p in protocols_observed if p)}); "
            "set seed.filter.protocol to disambiguate."
        )

    if not selected:
        raise ValueError(
            "knowledge_package matched no seeds. "
            f"protocols_observed={sorted(p for p in protocols_observed if p)}, "
            f"filter={{protocol={protocol_filter!r}, direction={direction_kind!r}, "
            f"grades={sorted(grades_allowed)}, message_classes={class_whitelist}}}, "
            f"skipped={{no_template={skipped_no_template}, protocol={skipped_protocol}, "
            f"direction={skipped_direction}, grade={skipped_grade}, class={skipped_class}}}"
        )

    selected.sort(key=lambda item: (item[0], item[1], item[2]))

    seeds_dir = path / "seeds"
    seeds: list[Message] = []
    for order, (_grade_priority, _class_id, _seed_id, ctx) in enumerate(selected):
        row = ctx["row"]
        file_name = row.get("file_name") or f"{row.get('seed_id', '')}.bin"
        bin_path = seeds_dir / file_name
        if bin_path.exists():
            data = bin_path.read_bytes()
        else:
            data = bytes.fromhex(row["payload_hex"])

        meta: dict[str, Any] = {
            "seed_index": order,
            "source": str(bin_path),
            "format": "knowledge_package",
            "package_dir": str(path),
            "seed_id": row.get("seed_id"),
            "message_class_id": row.get("message_class_id"),
            "grade": ctx["grade"],
            "representativeness": row.get("representativeness"),
            "reachability": row.get("reachability"),
            "source_sample_id": row.get("source_sample_id"),
            "protocol": ctx["template_protocol"],
            "direction": ctx["template_direction"],
        }
        seeds.append(Message(data=data, meta=meta))

    return seeds


def _parse_hex_line(line: str) -> bytes:
    # Allow "aa bb cc" or "aabbcc" or "0x.." tokens.
    cleaned = (
        line.replace("0x", "")
        .replace("0X", "")
        .replace(" ", "")
        .replace("\t", "")
        .replace(":", "")
        .replace("-", "")
    )
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Invalid hex line length: {line!r}")
    return bytes.fromhex(cleaned)


def _parse_optional_int(value: str, *, base: int = 10, default: int = 0) -> int:
    try:
        return int(value.strip(), base)
    except (AttributeError, TypeError, ValueError):
        return default


def _parse_optional_float(value: str, *, default: float = 0.0) -> float:
    try:
        return float(value.strip())
    except (AttributeError, TypeError, ValueError):
        return default


def _load_hex_lines(path: Path) -> list[Message]:
    seeds: list[Message] = []
    for idx, line in enumerate(_iter_non_empty_lines(path)):
        seeds.append(Message(data=_parse_hex_line(line), meta={"seed_index": idx, "source": str(path)}))
    if not seeds:
        raise ValueError(f"No seeds found in hex file: {path}")
    return seeds


def _load_nmea_lines(path: Path) -> list[Message]:
    seeds: list[Message] = []
    for idx, line in enumerate(_iter_non_empty_lines(path)):
        seeds.append(
            Message(
                data=(line.rstrip("\r\n") + "\r\n").encode("ascii", errors="replace"),
                meta={"seed_index": idx, "source": str(path)},
            )
        )
    if not seeds:
        raise ValueError(f"No seeds found in NMEA file: {path}")
    return seeds


_CANDUMP_RE = re.compile(r"\((?P<ts>[0-9]+\.[0-9]+)\)\s+(?P<iface>\S+)\s+(?P<iddata>\S+)")


def _load_candump(path: Path) -> list[Message]:
    seeds: list[Message] = []

    for idx, line in enumerate(_iter_non_empty_lines(path)):
        can_id: int | None = None
        data: bytes | None = None
        is_fd = False

        m = _CANDUMP_RE.search(line)
        if m:
            iface = m.group("iface")
            iddata = m.group("iddata")
            if "##" in iddata:
                is_fd = True
                can_id_hex, data_hex = iddata.split("##", 1)
            elif "#" in iddata:
                can_id_hex, data_hex = iddata.split("#", 1)
            else:
                can_id_hex, data_hex = iddata, ""

            can_id = int(can_id_hex, 16)
            data = bytes.fromhex(data_hex) if data_hex else b""
            seeds.append(
                Message(
                    data=data,
                    meta={
                        "seed_index": idx,
                        "source": str(path),
                        "iface": iface,
                        "can_id": can_id,
                        "is_fd": is_fd,
                        "is_extended": can_id > 0x7FF,
                    },
                )
            )
            continue

        # candump -L / other text formats: "can0 123 [8] 11 22 .."
        tokens = line.split()
        if len(tokens) >= 3 and tokens[1].lower() != "rx" and tokens[1].lower() != "tx":
            iface = tokens[0]
            try:
                can_id = int(tokens[1], 16)
            except ValueError:
                can_id = None
            if can_id is not None:
                # Find [dlc] token.
                data_tokens = [t for t in tokens[2:] if not t.startswith("[") and not t.endswith("]")]
                hex_bytes: list[str] = []
                for t in data_tokens:
                    if re.fullmatch(r"[0-9a-fA-F]{2}", t):
                        hex_bytes.append(t)
                data = bytes.fromhex("".join(hex_bytes)) if hex_bytes else b""
                seeds.append(
                    Message(
                        data=data,
                        meta={
                            "seed_index": idx,
                            "source": str(path),
                            "iface": iface,
                            "can_id": can_id,
                            "is_fd": False,
                            "is_extended": can_id > 0x7FF,
                        },
                    )
                )
                continue

        raise ValueError(f"Unrecognized candump line: {line!r}")

    if not seeds:
        raise ValueError(f"No seeds found in candump file: {path}")
    return seeds


_CANALYZAT0R_SECTION_MARKER = "\n=============\n"
_CANALYZAT0R_ELEMENT_MARKER = "\n-------------\n"


def _load_canalyzat0r_export(path: Path) -> list[Message]:
    """
    Parse CANalyzat0r "project export" text file and extract Packets as CAN frame seeds.

    The format is documented implicitly in CANalyzat0r `Strings.py`:
      - section marker: "\\n=============\\n"
      - element marker: "\\n-------------\\n"
      - sections: Project / PacketSets / Packets / KnownPackets
    """

    raw = path.read_text(encoding="utf-8", errors="replace")
    text = raw.replace("\r\n", "\n")

    # Parse section by lines to avoid delimiter edge-cases.
    lines = text.split("\n")
    start: int | None = None
    for i, line in enumerate(lines):
        if line.strip() == "Packets:":
            start = i + 1
            break
    if start is None:
        raise ValueError(f"CANalyzat0r export missing 'Packets:' section: {path}")

    # Read until next section marker line.
    end = len(lines)
    for j in range(start, len(lines)):
        if lines[j].strip() == "=============":
            end = j
            break

    body_lines = lines[start:end]

    # Elements are separated by a line containing "-------------".
    blobs: list[str] = []
    buf: list[str] = []
    for line in body_lines:
        if line.strip() == "-------------":
            blob = "\n".join(buf).strip()
            if blob:
                blobs.append(blob)
            buf = []
            continue
        buf.append(line)
    last = "\n".join(buf).strip()
    if last:
        blobs.append(last)

    seeds: list[Message] = []
    for idx, blob in enumerate(blobs):
        try:
            packet = json.loads(blob)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid CANalyzat0r packet JSON at index {idx} in {path}") from e

        if not isinstance(packet, dict):
            continue

        can_id_str = str(packet.get("CANID", "")).strip()
        data_hex = str(packet.get("data", "")).strip()
        iface = str(packet.get("iface", "")).strip()
        ts = str(packet.get("timestamp", "")).strip()

        # Best-effort normalization.
        if can_id_str.lower().startswith("0x"):
            can_id_str = can_id_str[2:]
        if data_hex.lower().startswith("0x"):
            data_hex = data_hex[2:]

        try:
            can_id = int(can_id_str, 16)
        except ValueError as e:
            raise ValueError(f"Invalid CANID in CANalyzat0r packet at index {idx}: {can_id_str!r}") from e

        try:
            data = bytes.fromhex(data_hex) if data_hex else b""
        except ValueError as e:
            raise ValueError(f"Invalid data hex in CANalyzat0r packet at index {idx}: {data_hex!r}") from e

        is_extended = can_id > 0x7FF
        is_fd = len(data) > 8
        seeds.append(
            Message(
                data=data,
                meta={
                    "seed_index": len(seeds),
                    "source": str(path),
                    "iface": iface,
                    "timestamp": ts,
                    "can_id": can_id,
                    "is_extended": is_extended,
                    "is_fd": is_fd,
                },
            )
        )

    if not seeds:
        raise ValueError(f"No packet seeds found in CANalyzat0r export: {path}")
    return seeds


def _parse_pcap_global_header(data: bytes) -> PcapGlobalHeader:
    if len(data) < 24:
        raise ValueError("pcap file too small")

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endianness, ts_res = "<", "us"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endianness, ts_res = ">", "us"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endianness, ts_res = "<", "ns"
    elif magic == b"\xa1\xb2\x3c\x4d":
        endianness, ts_res = ">", "ns"
    else:
        raise ValueError("Unsupported pcap magic")

    _, ver_major, ver_minor, _thiszone, _sigfigs, snaplen, network = struct.unpack(
        f"{endianness}IHHIIII", data[:24]
    )
    return PcapGlobalHeader(
        endianness=endianness,
        ts_resolution=ts_res,
        version_major=ver_major,
        version_minor=ver_minor,
        snaplen=snaplen,
        network=network,
    )


def _load_pcap(path: Path) -> list[Message]:
    return _load_pcap_from_bytes(path=path, data=path.read_bytes())


def _load_pcap_any(path: Path) -> list[Message]:
    data = path.read_bytes()
    # pcapng Section Header Block starts with 0x0A0D0D0A
    if len(data) >= 4 and data[:4] == b"\x0a\x0d\x0d\x0a":
        return _load_pcapng_from_bytes(path=path, data=data)
    return _load_pcap_from_bytes(path=path, data=data)


def _load_pcap_from_bytes(*, path: Path, data: bytes) -> list[Message]:
    seeds: list[Message] = []
    gh = _parse_pcap_global_header(data[:24])

    offset = 24
    pkt_index = 0
    while offset + 16 <= len(data):
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(
            f"{gh.endianness}IIII", data[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > len(data):
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len

        seeds.append(
            Message(
                data=pkt,
                meta={
                    "seed_index": pkt_index,
                    "source": str(path),
                    "pcap_global": {
                        "endianness": gh.endianness,
                        "ts_resolution": gh.ts_resolution,
                        "version_major": gh.version_major,
                        "version_minor": gh.version_minor,
                        "snaplen": gh.snaplen,
                        "linktype": gh.network,
                    },
                    "pcap": {
                        "ts_sec": ts_sec,
                        "ts_sub": ts_sub,
                        "ts_resolution": gh.ts_resolution,
                        "incl_len": incl_len,
                        "orig_len": orig_len,
                        "linktype": gh.network,
                    },
                },
            )
        )
        pkt_index += 1

    if not seeds:
        raise ValueError(f"No packets found in pcap file: {path}")
    return seeds
_PCAPNG_SHB = 0x0A0D0D0A
_PCAPNG_IDB = 0x00000001
_PCAPNG_SPB = 0x00000003
_PCAPNG_EPB = 0x00000006


def _load_pcapng(path: Path) -> list[Message]:
    return _load_pcapng_from_bytes(path=path, data=path.read_bytes())


def _load_pcapng_from_bytes(*, path: Path, data: bytes) -> list[Message]:
    if len(data) < 12:
        raise ValueError("pcapng file too small")
    if struct.unpack_from("<I", data, 0)[0] != _PCAPNG_SHB:
        raise ValueError("pcapng missing Section Header Block")

    # Determine byte order from SHB Byte-Order Magic field (offset 8).
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endianness = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endianness = ">"
    else:
        raise ValueError("pcapng unsupported byte-order magic")

    def u32(off: int) -> int:
        return struct.unpack_from(f"{endianness}I", data, off)[0]

    def u16(off: int) -> int:
        return struct.unpack_from(f"{endianness}H", data, off)[0]

    def _read_block(off: int) -> tuple[int, int, bytes, int]:
        if off + 12 > len(data):
            raise ValueError("pcapng truncated block header")
        btype = u32(off)
        blen = u32(off + 4)
        if blen < 12 or blen % 4 != 0:
            raise ValueError(f"pcapng invalid block length: {blen}")
        end_off = off + blen
        if end_off > len(data):
            raise ValueError("pcapng truncated block")
        blen2 = u32(end_off - 4)
        if blen2 != blen:
            raise ValueError("pcapng block length mismatch")
        body = data[off + 8 : end_off - 4]
        return btype, blen, body, end_off

    def _parse_options(opt_data: bytes) -> dict[int, bytes]:
        opts: dict[int, bytes] = {}
        o = 0
        while o + 4 <= len(opt_data):
            code = struct.unpack_from(f"{endianness}H", opt_data, o)[0]
            length = struct.unpack_from(f"{endianness}H", opt_data, o + 2)[0]
            o += 4
            if code == 0 and length == 0:
                break
            val = opt_data[o : o + length]
            o += length
            # 32-bit padding
            o = (o + 3) & ~3
            opts[int(code)] = bytes(val)
        return opts

    # Track interface_id -> (linktype, snaplen, ts_resolution)
    interfaces: dict[int, tuple[int, int, str]] = {}

    seeds: list[Message] = []
    pkt_index = 0
    off = 0
    while off < len(data):
        btype, _blen, body, next_off = _read_block(off)
        off = next_off

        if btype == _PCAPNG_SHB:
            interfaces = {}
            continue

        if btype == _PCAPNG_IDB:
            if len(body) < 8:
                continue
            linktype = int(struct.unpack_from(f"{endianness}H", body, 0)[0])
            snaplen = int(struct.unpack_from(f"{endianness}I", body, 4)[0])
            opts = _parse_options(body[8:])
            ts_res = "us"
            if 9 in opts and opts[9]:
                v = opts[9][0]
                if (v & 0x80) == 0:
                    # base-10 resolution, exponent is v
                    exp = int(v & 0x7F)
                    if exp == 9:
                        ts_res = "ns"
                    elif exp == 6:
                        ts_res = "us"
            iface_id = len(interfaces)
            interfaces[iface_id] = (linktype, snaplen, ts_res)
            continue

        if btype == _PCAPNG_EPB:
            if len(body) < 20:
                continue
            iface_id = int(struct.unpack_from(f"{endianness}I", body, 0)[0])
            ts_high = int(struct.unpack_from(f"{endianness}I", body, 4)[0])
            ts_low = int(struct.unpack_from(f"{endianness}I", body, 8)[0])
            cap_len = int(struct.unpack_from(f"{endianness}I", body, 12)[0])
            pkt_len = int(struct.unpack_from(f"{endianness}I", body, 16)[0])
            pkt_off = 20
            pkt_data = body[pkt_off : pkt_off + cap_len]
            if iface_id not in interfaces:
                # Fallback if IDB missing.
                linktype, snaplen, ts_res = 1, 65535, "us"
            else:
                linktype, snaplen, ts_res = interfaces[iface_id]

            ts64 = (ts_high << 32) | ts_low
            scale = 1_000_000_000 if ts_res == "ns" else 1_000_000
            ts_sec = int(ts64 // scale)
            ts_sub = int(ts64 % scale)

            seeds.append(
                Message(
                    data=bytes(pkt_data),
                    meta={
                        "seed_index": pkt_index,
                        "source": str(path),
                        "pcap_global": {
                            "endianness": "<",
                            "ts_resolution": ts_res,
                            "version_major": 2,
                            "version_minor": 4,
                            "snaplen": snaplen,
                            "linktype": linktype,
                        },
                        "pcap": {
                            "ts_sec": ts_sec,
                            "ts_sub": ts_sub,
                            "ts_resolution": ts_res,
                            "incl_len": cap_len,
                            "orig_len": pkt_len,
                            "linktype": linktype,
                            "pcapng": {"interface_id": iface_id},
                        },
                    },
                )
            )
            pkt_index += 1
            continue

        if btype == _PCAPNG_SPB:
            # Simple Packet Block: 4 bytes packet_len then packet_data.
            if len(body) < 4:
                continue
            pkt_len = int(struct.unpack_from(f"{endianness}I", body, 0)[0])
            pkt_data = body[4 : 4 + pkt_len]
            if interfaces:
                linktype, snaplen, ts_res = interfaces[min(interfaces.keys())]
            else:
                linktype, snaplen, ts_res = 1, 65535, "us"
            seeds.append(
                Message(
                    data=bytes(pkt_data),
                    meta={
                        "seed_index": pkt_index,
                        "source": str(path),
                        "pcap_global": {
                            "endianness": "<",
                            "ts_resolution": ts_res,
                            "version_major": 2,
                            "version_minor": 4,
                            "snaplen": snaplen,
                            "linktype": linktype,
                        },
                        "pcap": {
                            "ts_sec": 0,
                            "ts_sub": 0,
                            "ts_resolution": ts_res,
                            "incl_len": len(pkt_data),
                            "orig_len": pkt_len,
                            "linktype": linktype,
                            "pcapng": {"simple": True},
                        },
                    },
                )
            )
            pkt_index += 1
            continue

    if not seeds:
        raise ValueError(f"No packets found in pcapng file: {path}")
    return seeds


# ---------------------------------------------------------------------------
# ASC (Vector / python-can ASCII trace) loader
# ---------------------------------------------------------------------------
# Typical line:
#   0.001234 1  123             Rx   d 8 11 22 33 44 55 66 77 88
#   0.002345 1  1ABCDEF8x       Rx   d 8 AA BB CC DD EE FF 00 11
# Also supports "date" / "base" / "no internal events log" header lines.
_ASC_RE = re.compile(
    r"^\s*(?P<ts>[0-9]+\.[0-9]+)\s+"     # timestamp
    r"(?P<channel>\d+)\s+"                # channel
    r"(?P<id>[0-9A-Fa-f]+)(?P<ext>x)?\s+" # CAN ID + optional extended flag
    r"(?P<dir>Rx|Tx)\s+"                  # direction
    r"[dr]\s+"                            # type (d=data, r=remote)
    r"(?P<dlc>\d+)\s+"                    # DLC
    r"(?P<data>[0-9A-Fa-f ]+)?",          # data bytes
    re.IGNORECASE,
)


def _load_asc(path: Path) -> list[Message]:
    """Load CAN traces in ASC (Vector / python-can) format."""
    seeds: list[Message] = []

    for idx, line in enumerate(_iter_non_empty_lines(path)):
        # Skip header lines (date, base, comments, etc.)
        if line.lower().startswith(("date", "base", "no ", "internal", "begin", "end", "start")):
            continue

        m = _ASC_RE.match(line)
        if m is None:
            continue

        ts = float(m.group("ts"))
        channel = int(m.group("channel"))
        can_id_str = m.group("id")
        is_extended = bool(m.group("ext"))
        direction = m.group("dir").lower()
        dlc = int(m.group("dlc"))
        data_str = m.group("data") or ""

        can_id = int(can_id_str, 16)

        data_tokens = data_str.strip().split()
        data_bytes = bytes(int(t, 16) for t in data_tokens[:dlc] if re.fullmatch(r"[0-9A-Fa-f]{1,2}", t))

        seeds.append(
            Message(
                data=data_bytes,
                meta={
                    "seed_index": len(seeds),
                    "source": str(path),
                    "format": "asc",
                    "timestamp": ts,
                    "channel": channel,
                    "can_id": can_id,
                    "is_extended": is_extended or can_id > 0x7FF,
                    "is_fd": dlc > 8,
                    "direction": direction,
                    "dlc": dlc,
                },
            )
        )

    if not seeds:
        raise ValueError(f"No CAN frames found in ASC file: {path}")
    return seeds


# ---------------------------------------------------------------------------
# BLF (Vector Binary Logging Format) loader — lightweight, no external deps
# ---------------------------------------------------------------------------
# BLF structure: file header (144 bytes "BLF0400") → object blocks
# Each object block: header signature "LOBJ" → ObjectHeader → payload
_BLF_FILE_SIGNATURE = b"BLF0"
_BLF_OBJ_SIGNATURE = b"LOBJ"
_BLF_CAN_MESSAGE = 1         # CAN_MESSAGE object type
_BLF_CAN_MESSAGE2 = 86       # CAN_MESSAGE2 object type
_BLF_CAN_FD_MESSAGE = 100    # CAN_FD_MESSAGE object type


def _load_blf(path: Path) -> list[Message]:
    """Load CAN traces in BLF (Vector Binary Logging Format).

    Parses the binary format directly without python-can dependency.
    Supports CAN_MESSAGE (type 1), CAN_MESSAGE2 (type 86), and
    CAN_FD_MESSAGE (type 100) object types.
    """
    data = path.read_bytes()
    if len(data) < 144:
        raise ValueError(f"BLF file too small: {path}")
    if data[:4] != _BLF_FILE_SIGNATURE:
        raise ValueError(f"BLF missing file signature: {path}")

    seeds: list[Message] = []
    offset = 144  # Skip file header

    while offset + 16 <= len(data):
        # Find next LOBJ signature
        sig_pos = data.find(_BLF_OBJ_SIGNATURE, offset)
        if sig_pos < 0:
            break

        if sig_pos + 16 > len(data):
            break

        # Object header: "LOBJ" (4) + header_size (2) + header_ver (2) + obj_size (4) + obj_type (4) + ...
        header_size = struct.unpack_from("<H", data, sig_pos + 4)[0]
        obj_size = struct.unpack_from("<I", data, sig_pos + 8)[0]
        obj_type = struct.unpack_from("<I", data, sig_pos + 12)[0]

        if obj_size < header_size or sig_pos + obj_size > len(data):
            offset = sig_pos + 4
            continue

        payload_start = sig_pos + header_size
        payload = data[payload_start : sig_pos + obj_size]

        if obj_type in (_BLF_CAN_MESSAGE, _BLF_CAN_MESSAGE2) and len(payload) >= 8:
            # CAN_MESSAGE: channel (2) + dlc (1) + flags (1) + can_id (4) + data[dlc]
            channel = struct.unpack_from("<H", payload, 0)[0]
            dlc = payload[2]
            flags = payload[3]
            can_id = struct.unpack_from("<I", payload, 4)[0]
            is_extended = bool(can_id & 0x80000000)
            can_id_val = can_id & 0x1FFFFFFF
            frame_data = payload[8 : 8 + min(dlc, len(payload) - 8)]

            seeds.append(
                Message(
                    data=frame_data,
                    meta={
                        "seed_index": len(seeds),
                        "source": str(path),
                        "format": "blf",
                        "can_id": can_id_val,
                        "is_extended": is_extended,
                        "is_fd": False,
                        "channel": channel,
                        "dlc": dlc,
                        "flags": flags,
                    },
                )
            )
        elif obj_type == _BLF_CAN_FD_MESSAGE and len(payload) >= 12:
            # CAN_FD_MESSAGE: channel (2) + dlc (1) + valid_bytes (1) +
            #   tx_count (1) + arb_id (4) + ... + data
            channel = struct.unpack_from("<H", payload, 0)[0]
            dlc = payload[2]
            valid_bytes = payload[3]
            can_id = struct.unpack_from("<I", payload, 4)[0]
            is_extended = bool(can_id & 0x80000000)
            can_id_val = can_id & 0x1FFFFFFF
            # FD data starts at offset 12 (after fixed header)
            actual_len = valid_bytes if valid_bytes > 0 else dlc
            frame_data = payload[12 : 12 + min(actual_len, len(payload) - 12)]

            seeds.append(
                Message(
                    data=frame_data,
                    meta={
                        "seed_index": len(seeds),
                        "source": str(path),
                        "format": "blf",
                        "can_id": can_id_val,
                        "is_extended": is_extended,
                        "is_fd": True,
                        "channel": channel,
                        "dlc": dlc,
                    },
                )
            )

        offset = sig_pos + max(obj_size, 4)
        # Align to 4-byte boundary
        offset = (offset + 3) & ~3

    if not seeds:
        raise ValueError(f"No CAN frames found in BLF file: {path}")
    return seeds


# ---------------------------------------------------------------------------
# CSV (generic CAN log CSV) loader
# ---------------------------------------------------------------------------
# Supports common CSV formats from various CAN tools:
#   timestamp,can_id,dlc,data
#   timestamp,channel,id,dir,dlc,d0,d1,...,d7
#   Time,ID,DLC,Data
# Auto-detects header and column mapping.

def _load_csv(path: Path) -> list[Message]:
    """Load CAN traces from CSV files.

    Auto-detects column mapping from header row. Supports hex and decimal
    CAN ID formats, space/colon-separated data, and individual byte columns.
    """
    import csv

    seeds: list[Message] = []

    with path.open("r", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header: list[str] | None = None
        col_map: dict[str, int] = {}

        for row_idx, row in enumerate(reader):
            if not row or all(c.strip() == "" for c in row):
                continue

            # First non-empty row: try to detect header
            if header is None:
                normalized = [c.strip().lower().replace(" ", "_") for c in row]
                # Check if this looks like a header
                header_keywords = {"time", "timestamp", "ts", "id", "can_id", "canid",
                                   "arb_id", "dlc", "data", "d0", "len", "length",
                                   "channel", "dir", "direction"}
                if any(kw in normalized for kw in header_keywords):
                    header = normalized
                    for i, col_name in enumerate(header):
                        col_map[col_name] = i
                    continue
                else:
                    # No header: assume timestamp,can_id,dlc,data
                    header = ["timestamp", "can_id", "dlc", "data"]
                    col_map = {h: i for i, h in enumerate(header) if i < len(row)}

            # Find CAN ID column
            id_col = col_map.get("can_id") or col_map.get("canid") or col_map.get("id") or col_map.get("arb_id")
            if id_col is None:
                continue
            if id_col >= len(row):
                continue

            can_id_str = row[id_col].strip()
            if not can_id_str:
                continue

            # Parse CAN ID (hex or decimal)
            try:
                if can_id_str.lower().startswith("0x"):
                    can_id = int(can_id_str, 16)
                elif any(c in "abcdefABCDEF" for c in can_id_str):
                    can_id = int(can_id_str, 16)
                else:
                    can_id = int(can_id_str)
            except ValueError:
                continue

            # Find data: try "data" column first, then individual byte columns d0..d7
            frame_data = b""
            data_col = col_map.get("data")
            if data_col is not None and data_col < len(row):
                data_str = row[data_col].strip()
                if data_str:
                    # Try hex parsing: "AABBCCDD" or "AA BB CC DD" or "AA:BB:CC:DD"
                    cleaned = data_str.replace(" ", "").replace(":", "").replace("-", "")
                    if cleaned.lower().startswith("0x"):
                        cleaned = cleaned[2:]
                    parsed_frame_data: bytes | None = None
                    try:
                        parsed_frame_data = bytes.fromhex(cleaned)
                    except ValueError:
                        # Try space-separated decimal
                        try:
                            parsed_frame_data = bytes(int(x) for x in data_str.split() if x.isdigit())
                        except (ValueError, OverflowError):
                            parsed_frame_data = None
                    if parsed_frame_data is not None:
                        frame_data = parsed_frame_data

            if not frame_data:
                # Try individual byte columns: d0, d1, ..., d7
                byte_cols = []
                for i in range(64):  # Support up to CAN FD (64 bytes)
                    bcol = col_map.get(f"d{i}")
                    if bcol is not None and bcol < len(row):
                        byte_cols.append(bcol)
                    else:
                        break
                if byte_cols:
                    byte_list: list[int] = []
                    for bcol in byte_cols:
                        v = row[bcol].strip()
                        if not v:
                            break
                        try:
                            # Byte columns (d0..d7) are hex by convention
                            cleaned_v = v[2:] if v.lower().startswith("0x") else v
                            byte_list.append(int(cleaned_v, 16))
                        except ValueError:
                            break
                    frame_data = bytes(byte_list)

            # Parse timestamp
            ts: float = 0.0
            ts_col = col_map.get("timestamp") or col_map.get("time") or col_map.get("ts")
            if ts_col is not None and ts_col < len(row):
                ts = _parse_optional_float(row[ts_col], default=0.0)

            # Parse DLC
            dlc: int = len(frame_data)
            dlc_col = col_map.get("dlc") or col_map.get("len") or col_map.get("length")
            if dlc_col is not None and dlc_col < len(row):
                dlc = _parse_optional_int(row[dlc_col], default=dlc)

            # Parse channel
            channel: int = 0
            ch_col = col_map.get("channel")
            if ch_col is not None and ch_col < len(row):
                channel = _parse_optional_int(row[ch_col], default=0)

            seeds.append(
                Message(
                    data=frame_data,
                    meta={
                        "seed_index": len(seeds),
                        "source": str(path),
                        "format": "csv",
                        "timestamp": ts,
                        "channel": channel,
                        "can_id": can_id,
                        "is_extended": can_id > 0x7FF,
                        "is_fd": dlc > 8 or len(frame_data) > 8,
                        "dlc": dlc,
                    },
                )
            )

    if not seeds:
        raise ValueError(f"No CAN frames found in CSV file: {path}")
    return seeds


# ---------------------------------------------------------------------------
# RINEX Navigation File (broadcast ephemeris) loader
# ---------------------------------------------------------------------------
# RINEX v2/v3 navigation files contain satellite ephemeris records.
# Each GPS satellite record is 8 lines: epoch line + 7 data lines with
# orbital parameters. We parse each record into a binary seed containing
# the key orbital elements, suitable for GNSS protocol fuzzing.

def _rinex_parse_float(s: str) -> float:
    """Parse RINEX-style float with 'D' exponent notation."""
    return float(s.strip().replace("D", "E").replace("d", "e"))


def _load_rinex_nav(path: Path) -> list[Message]:
    """Load GNSS satellite ephemeris records from a RINEX navigation file.

    Parses RINEX v2 (*.XXn) and v3 (*.rnx) broadcast ephemeris files.
    Each satellite record is converted to a binary seed containing PRN,
    epoch, clock parameters, and orbital elements packed as doubles.
    """
    lines = path.read_text(encoding="ascii", errors="replace").splitlines()
    seeds: list[Message] = []

    # Skip header (everything until "END OF HEADER")
    header_end = 0
    ionosphere_alpha: list[float] = []
    ionosphere_beta: list[float] = []
    rinex_version = 2

    for i, line in enumerate(lines):
        if "RINEX VERSION" in line:
            rinex_version = int(_parse_optional_float(line[:9], default=float(rinex_version)))
        if "ION ALPHA" in line:
            values: list[float] = []
            for j in range(4):
                field = line[2 + j * 12 : 2 + (j + 1) * 12]
                if field.strip():
                    values.append(_rinex_parse_float(field))
            if len(values) == 4:
                ionosphere_alpha = values
        if "ION BETA" in line:
            values = []
            for j in range(4):
                field = line[2 + j * 12 : 2 + (j + 1) * 12]
                if field.strip():
                    values.append(_rinex_parse_float(field))
            if len(values) == 4:
                ionosphere_beta = values
        if "END OF HEADER" in line:
            header_end = i + 1
            break

    # Parse satellite records (RINEX v2: 8 lines per record)
    data_lines = lines[header_end:]
    idx = 0
    while idx < len(data_lines):
        line0 = data_lines[idx]
        if not line0.strip():
            idx += 1
            continue

        # Epoch line: PRN, year, month, day, hour, minute, second, clock bias/drift/rate
        try:
            if rinex_version >= 3:
                # RINEX 3: "G01 2025 03 09 00 00 00  1.234D-04 ..."
                sat_sys = line0[0]
                prn = int(line0[1:3])
                year = int(line0[4:8])
                month = int(line0[9:11])
                day = int(line0[12:14])
                hour = int(line0[15:17])
                minute = int(line0[18:20])
                second = int(line0[21:23])
                af0 = _rinex_parse_float(line0[23:42])
                af1 = _rinex_parse_float(line0[42:61])
                af2 = _rinex_parse_float(line0[61:80])
            else:
                # RINEX 2: "PRN YY MM DD HH MM SS.S af0 af1 af2"
                prn = int(line0[0:2])
                year = int(line0[3:5])
                if year < 80:
                    year += 2000
                else:
                    year += 1900
                month = int(line0[6:8])
                day = int(line0[9:11])
                hour = int(line0[12:14])
                minute = int(line0[15:17])
                second = int(float(line0[17:22]))
                af0 = _rinex_parse_float(line0[22:41])
                af1 = _rinex_parse_float(line0[41:60])
                af2 = _rinex_parse_float(line0[60:79])
                sat_sys = "G"
        except (ValueError, IndexError):
            idx += 1
            continue

        # Read 7 broadcast orbit lines (each has 4 values)
        orbit_params: list[float] = []
        record_ok = True
        for j in range(1, 8):
            if idx + j >= len(data_lines):
                record_ok = False
                break
            orbit_line = data_lines[idx + j]
            for k in range(4):
                start = 3 + k * 19 if rinex_version >= 3 else 3 + k * 19
                end = start + 19
                field = orbit_line[start:end].strip() if start < len(orbit_line) else ""
                if field:
                    try:
                        orbit_params.append(_rinex_parse_float(field))
                    except ValueError:
                        orbit_params.append(0.0)
                else:
                    orbit_params.append(0.0)

        if not record_ok:
            idx += 1
            continue
        idx += 8

        # Pack ephemeris as binary seed: PRN(1) + epoch(7 bytes) + af0/af1/af2 + 28 orbital params
        # Total: 1 + 7 + 3*8 + 28*8 = 256 bytes
        ephem_bytes = struct.pack("B", prn & 0xFF)
        ephem_bytes += struct.pack(">HBBBBb", year, month, day, hour, minute, second)
        ephem_bytes += struct.pack(">ddd", af0, af1, af2)
        for op in orbit_params[:28]:
            ephem_bytes += struct.pack(">d", op)

        seeds.append(
            Message(
                data=ephem_bytes,
                meta={
                    "seed_index": len(seeds),
                    "source": str(path),
                    "format": "rinex",
                    "sat_system": sat_sys,
                    "prn": prn,
                    "epoch": f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z",
                    "af0": af0,
                    "af1": af1,
                    "af2": af2,
                    "orbit_params_count": len(orbit_params),
                    "ionosphere_alpha": ionosphere_alpha,
                    "ionosphere_beta": ionosphere_beta,
                },
            )
        )

    if not seeds:
        raise ValueError(f"No satellite ephemeris records found in RINEX file: {path}")
    return seeds

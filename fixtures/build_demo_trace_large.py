"""One-off generator for fixtures/demo_trace_large.jsonl.

Run this script to regenerate the bundled larger demo trace. The output
is committed under fixtures/ so end users don't need to re-run it.
"""

from __future__ import annotations

import json
from pathlib import Path


def can_periodic(records: list[dict], t0: float, frame_id: str, base_payload: str, count: int, period: float) -> float:
    """Emit `count` periodic CAN frames, varying the last byte to simulate a counter."""
    base_bytes = bytes.fromhex(base_payload)
    for index in range(count):
        payload = base_bytes[:-1] + bytes([(base_bytes[-1] + index) & 0xFF])
        records.append(
            {
                "timestamp": round(t0 + index * period, 4),
                "protocol": "CAN",
                "transport": "CAN",
                "channel": "can0",
                "direction": "tx",
                "frame_id": frame_id,
                "payload_hex": payload.hex(),
                "source_type": "sim",
                "source_file": "demo_trace_large.jsonl",
                "vehicle_model": "mock_platform_large",
                "capture_batch": "demo_batch_large",
                "note": f"periodic {frame_id}",
            }
        )
    return t0 + count * period


def uds_pair(records: list[dict], t: float, conv: str, req_hex: str, resp_hex: str, *, frame_req: str = "0x7E0", frame_resp: str = "0x7E8", note: str = "") -> float:
    sid_request = req_hex[:2]
    sid_response = resp_hex[:2]
    records.append(
        {
            "timestamp": round(t, 4),
            "protocol": "UDS",
            "transport": "CAN",
            "channel": "can0",
            "direction": "tester_to_ecu",
            "frame_id": frame_req,
            "service_hint": f"0x{sid_request}",
            "conversation_id": conv,
            "payload_hex": req_hex,
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": note,
        }
    )
    records.append(
        {
            "timestamp": round(t + 0.01, 4),
            "protocol": "UDS",
            "transport": "CAN",
            "channel": "can0",
            "direction": "ecu_to_tester",
            "frame_id": frame_resp,
            "service_hint": f"0x{sid_response}",
            "conversation_id": conv,
            "payload_hex": resp_hex,
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": note,
        }
    )
    return t + 0.03


def someip_pair(records: list[dict], t: float, conv: str, service: int, method: int, payload: str, resp_payload: str) -> float:
    header_req = f"{service:04X}{method:04X}00000010{payload:0<8}0001000100"
    header_resp = f"{service:04X}{method:04X}00000010{resp_payload:0<8}0001000180"
    records.append(
        {
            "timestamp": round(t, 4),
            "protocol": "SOMEIP",
            "transport": "UDP",
            "channel": "eth0",
            "direction": "client_to_server",
            "frame_id": None,
            "conversation_id": conv,
            "payload_hex": (header_req + payload).lower(),
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": f"someip svc={service:04X} mth={method:04X}",
        }
    )
    records.append(
        {
            "timestamp": round(t + 0.012, 4),
            "protocol": "SOMEIP",
            "transport": "UDP",
            "channel": "eth0",
            "direction": "server_to_client",
            "frame_id": None,
            "conversation_id": conv,
            "payload_hex": (header_resp + resp_payload).lower(),
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": f"someip svc={service:04X} mth={method:04X}",
        }
    )
    return t + 0.04


def doip_pair(records: list[dict], t: float, conv: str, uds_req: str, uds_resp: str) -> float:
    body_req = f"0E800010{uds_req}"
    body_resp = f"00100E80{uds_resp}"
    length_req = len(uds_req) // 2 + 4
    length_resp = len(uds_resp) // 2 + 4
    records.append(
        {
            "timestamp": round(t, 4),
            "protocol": "DOIP",
            "transport": "TCP",
            "channel": "eth1",
            "direction": "client_to_server",
            "frame_id": None,
            "conversation_id": conv,
            "payload_hex": (f"02FD8001{length_req:08X}" + body_req).lower(),
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": "doip diagnostic",
        }
    )
    records.append(
        {
            "timestamp": round(t + 0.015, 4),
            "protocol": "DOIP",
            "transport": "TCP",
            "channel": "eth1",
            "direction": "server_to_client",
            "frame_id": None,
            "conversation_id": conv,
            "payload_hex": (f"02FD8002{length_resp:08X}" + body_resp).lower(),
            "source_type": "sim",
            "source_file": "demo_trace_large.jsonl",
            "vehicle_model": "mock_platform_large",
            "capture_batch": "demo_batch_large",
            "note": "doip diagnostic",
        }
    )
    return t + 0.05


def build() -> list[dict]:
    records: list[dict] = []

    t = 0.0
    t = can_periodic(records, t, "0x180", "1122334455667700", 12, 0.02)
    t = can_periodic(records, t, "0x200", "AABBCCDD00000000", 10, 0.025)
    t = can_periodic(records, t, "0x310", "0011223344556677", 8, 0.03)
    t = can_periodic(records, t, "0x420", "FFEE0011AABBCCDD", 8, 0.04)
    t = can_periodic(records, t, "0x511", "DEADBEEF12345678", 6, 0.05)

    t = 1.6
    t = uds_pair(records, t, "uds_session_01", "1003", "5003001932", note="extended session")
    t = uds_pair(records, t, "uds_session_01", "2701", "67011234ABCD", note="seed")
    t = uds_pair(records, t, "uds_session_01", "270212345678", "6702", note="key (positive)")
    t = uds_pair(records, t, "uds_session_01", "22F190", "62F190" + b"LVEHFUZZSIM00001".hex(), note="read VIN")
    t = uds_pair(records, t, "uds_session_01", "22F191", "62F191" + b"SIM-ECU-0001".hex(), note="read part #")
    t = uds_pair(records, t, "uds_session_01", "22F195", "62F195" + b"VEHFUZZ-UDS-1.0".hex(), note="read sw #")
    t = uds_pair(records, t, "uds_session_01", "2EF19012345678", "6EF190", note="write DID")
    t = uds_pair(records, t, "uds_session_01", "31010203", "7101020300", note="routine start")
    t = uds_pair(records, t, "uds_session_01", "33010203", "73010203AB", note="routine result")
    t = uds_pair(records, t, "uds_session_01", "3E00", "7E00", note="tester present")
    t = uds_pair(records, t, "uds_session_01", "1101", "5101", note="ecu reset")

    t = 2.3
    t = uds_pair(records, t, "uds_session_02", "1003", "5003001932", note="reentry")
    t = uds_pair(records, t, "uds_session_02", "2703", "670356781234", note="security level 2 seed")
    t = uds_pair(records, t, "uds_session_02", "2704ABCD1234", "6704", note="security level 2 key")
    t = uds_pair(records, t, "uds_session_02", "22F199", "62F199" + ("0" * 32), note="read DID F199")
    t = uds_pair(records, t, "uds_session_02", "22F1A0", "62F1A0" + ("AA" * 8), note="read DID F1A0")
    t = uds_pair(records, t, "uds_session_02", "2EF199" + ("11" * 16), "6EF199", note="write DID F199")
    t = uds_pair(records, t, "uds_session_02", "31010102", "71010102", note="routine 0x0102")
    t = uds_pair(records, t, "uds_session_02", "1002", "5002001932", note="programming session")

    t = 2.9
    t = uds_pair(records, t, "uds_neg_01", "27FF", "7F2712", note="sub-function not supported (negative)")
    t = uds_pair(records, t, "uds_neg_01", "22DEAD", "7F2231", note="request out of range (negative)")
    t = uds_pair(records, t, "uds_neg_01", "31010001", "7F3133", note="security access denied (negative)")
    t = uds_pair(records, t, "uds_neg_01", "1004", "7F1012", note="invalid session")

    t = 3.2
    t = someip_pair(records, t, "someip_conv_01", 0x1234, 0x0001, "11223344", "AABBCCDD")
    t = someip_pair(records, t, "someip_conv_01", 0x1234, 0x0002, "55667788", "44332211")
    t = someip_pair(records, t, "someip_conv_01", 0x1234, 0x0003, "DEADBEEF", "01020304")
    t = someip_pair(records, t, "someip_conv_02", 0x5678, 0x0010, "12345678", "87654321")
    t = someip_pair(records, t, "someip_conv_02", 0x5678, 0x0011, "ABCD0001", "0001ABCD")

    t = 3.7
    t = doip_pair(records, t, "doip_conv_01", "1003", "5003001932")
    t = doip_pair(records, t, "doip_conv_01", "22F190", "62F190" + b"LVEHFUZZSIM00001".hex())
    t = doip_pair(records, t, "doip_conv_01", "22F187", "62F187" + b"PART-XYZ".hex())
    t = doip_pair(records, t, "doip_conv_01", "3E00", "7E00")
    t = doip_pair(records, t, "doip_conv_01", "31010203", "7101020300")

    return records


def main(out_path: Path) -> None:
    records = build()
    with out_path.open("w", encoding="utf-8") as handle:
        for row in records:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"wrote {len(records)} records to {out_path}")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    target = here / "demo_trace_large.jsonl"
    main(target)

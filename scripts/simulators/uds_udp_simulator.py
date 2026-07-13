#!/usr/bin/env python3
from __future__ import annotations

import argparse
import signal
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path


DEFAULT_SEED = bytes.fromhex("1234")
DEFAULT_SECURITY_MASK = bytes.fromhex("A55A")
DEFAULT_SECONDARY_SEED = bytes.fromhex("5678")
DEFAULT_SECONDARY_MASK = bytes.fromhex("0F0F")
DEFAULT_VIN = b"LVEHFUZZSIM000001"
DEFAULT_PART_NUMBER = b"SIM-ECU-0001"
DEFAULT_SW_NUMBER = b"VEHFUZZ-UDS-1.0"


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(value ^ right[index % len(right)] for index, value in enumerate(left))


def _nrc(request_sid: int, code: int) -> bytes:
    return bytes((0x7F, request_sid & 0xFF, code & 0xFF))


def _positive(request_sid: int, payload: bytes = b"") -> bytes:
    return bytes(((request_sid + 0x40) & 0xFF,)) + payload


def _supports_suppress_response(sid: int) -> bool:
    return sid in {0x10, 0x11, 0x31, 0x3E}


@dataclass
class ClientState:
    session: int = 0x01
    unlocked_levels: set[int] = field(default_factory=set)
    pending_seed_subfunction: int | None = None
    failed_security_attempts: dict[int, int] = field(default_factory=dict)
    lockout_until_by_level: dict[int, float] = field(default_factory=dict)
    last_activity: float = field(default_factory=time.monotonic)
    routine_running: bool = False
    routine_result: bytes = b"\x90\x00"
    did_store: dict[int, bytes] = field(default_factory=lambda: {0xF199: b"\x20\x26"})

    def clear_access(self) -> None:
        self.unlocked_levels.clear()
        self.pending_seed_subfunction = None

    def expire_if_needed(self, s3_timeout_s: float) -> None:
        now = time.monotonic()
        if s3_timeout_s > 0 and now - self.last_activity > s3_timeout_s:
            self.session = 0x01
            self.clear_access()
            self.routine_running = False
            self.routine_result = b"\x90\x00"
        self.last_activity = now

    def reset(self) -> None:
        did_store = dict(self.did_store)
        self.session = 0x01
        self.unlocked_levels = set()
        self.pending_seed_subfunction = None
        self.failed_security_attempts = {}
        self.lockout_until_by_level = {}
        self.last_activity = time.monotonic()
        self.routine_running = False
        self.routine_result = b"\x90\x00"
        self.did_store = did_store


class UdsUdpSimulator:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        response_delay_ms: int,
        negative_response_delay_ms: int,
        s3_timeout_s: float,
        privileged_session: int,
        primary_seed_subfunction: int,
        primary_key_subfunction: int,
        security_mask: bytes,
        secondary_seed_subfunction: int,
        secondary_key_subfunction: int,
        secondary_security_seed: bytes,
        secondary_security_mask: bytes,
        multi_security_levels: bool,
        max_security_failures: int,
        lockout_s: float,
        honor_suppress_response: bool,
    ) -> None:
        self._host = host
        self._port = port
        self._response_delay_s = max(0.0, response_delay_ms / 1000.0)
        self._negative_response_delay_s = max(0.0, negative_response_delay_ms / 1000.0)
        self._s3_timeout_s = max(0.0, float(s3_timeout_s))
        self._privileged_session = int(privileged_session) & 0x7F
        self._max_security_failures = max(1, int(max_security_failures))
        self._lockout_s = max(0.0, float(lockout_s))
        self._honor_suppress_response = bool(honor_suppress_response)
        self._security_families: dict[int, dict[str, bytes | int]] = {
            int(primary_seed_subfunction) & 0x7F: {
                "seed_subfunction": int(primary_seed_subfunction) & 0x7F,
                "key_subfunction": int(primary_key_subfunction) & 0x7F,
                "seed": DEFAULT_SEED,
                "mask": bytes(security_mask),
            }
        }
        if multi_security_levels:
            self._security_families[int(secondary_seed_subfunction) & 0x7F] = {
                "seed_subfunction": int(secondary_seed_subfunction) & 0x7F,
                "key_subfunction": int(secondary_key_subfunction) & 0x7F,
                "seed": bytes(secondary_security_seed),
                "mask": bytes(secondary_security_mask),
            }
        self._states: dict[tuple[str, int], ClientState] = {}
        self._running = True
        self._sock: socket.socket | None = None

    def bind(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self._host, self._port))
        self._sock = sock

    def close(self) -> None:
        self._running = False
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def stop(self, *_args: object) -> None:
        self.close()

    def serve_forever(self) -> None:
        if self._sock is None:
            raise RuntimeError("simulator is not bound")

        while self._running:
            try:
                data, addr = self._sock.recvfrom(65535)
            except OSError:
                break

            response, positive = self._handle_request(data, addr)
            if response is None:
                continue
            delay_s = self._response_delay_s if positive else self._negative_response_delay_s
            if delay_s > 0:
                time.sleep(delay_s)
            self._sock.sendto(response, addr)

    def _state_for(self, addr: tuple[str, int]) -> ClientState:
        state = self._states.get(addr)
        if state is None:
            state = ClientState()
            self._states[addr] = state
        state.expire_if_needed(self._s3_timeout_s)
        return state

    def _handle_request(self, data: bytes, addr: tuple[str, int]) -> tuple[bytes | None, bool]:
        if not data:
            return None, False

        state = self._state_for(addr)
        sid = data[0]
        suppress = len(data) >= 2 and bool(data[1] & 0x80) and _supports_suppress_response(sid)

        if sid == 0x10:
            response = self._handle_session_control(state, data)
        elif sid == 0x11:
            response = self._handle_ecu_reset(state, data)
        elif sid == 0x22:
            response = self._handle_read_did(state, data)
        elif sid == 0x27:
            response = self._handle_security_access(state, data)
        elif sid == 0x2E:
            response = self._handle_write_did(state, data)
        elif sid == 0x31:
            response = self._handle_routine_control(state, data)
        elif sid == 0x3E:
            response = self._handle_tester_present(state, data)
        else:
            response = _nrc(sid, 0x11)

        if response is None:
            return None, False
        if suppress and self._honor_suppress_response and response[0] != 0x7F:
            return None, True
        return response, response[0] != 0x7F

    def _handle_session_control(self, state: ClientState, data: bytes) -> bytes:
        if len(data) != 2:
            return _nrc(0x10, 0x13)
        session = data[1] & 0x7F
        if session not in {0x01, self._privileged_session}:
            return _nrc(0x10, 0x12)
        state.session = session
        if session == 0x01:
            state.clear_access()
            state.routine_running = False
        return _positive(0x10, bytes((session, 0x00, 0x32, 0x01, 0xF4)))

    def _handle_ecu_reset(self, state: ClientState, data: bytes) -> bytes:
        if len(data) != 2:
            return _nrc(0x11, 0x13)
        reset_type = data[1] & 0x7F
        if reset_type not in {0x01, 0x03}:
            return _nrc(0x11, 0x12)
        response = _positive(0x11, bytes((reset_type,)))
        state.reset()
        return response

    def _handle_tester_present(self, state: ClientState, data: bytes) -> bytes:
        if len(data) != 2:
            return _nrc(0x3E, 0x13)
        sub_function = data[1] & 0x7F
        if sub_function != 0x00:
            return _nrc(0x3E, 0x12)
        state.last_activity = time.monotonic()
        return _positive(0x3E, b"\x00")

    def _security_family(self, sub_function: int) -> dict[str, bytes | int] | None:
        normalized = int(sub_function) & 0x7F
        for family in self._security_families.values():
            if not isinstance(family, dict):
                continue
            seed_subfunction = int(family["seed_subfunction"]) & 0x7F
            key_subfunction = int(family["key_subfunction"]) & 0x7F
            if normalized in {seed_subfunction, key_subfunction}:
                return dict(family)
        return None

    def _primary_security_level(self) -> int | None:
        levels = list(self._security_families)
        return int(levels[0]) & 0x7F if levels else None

    def _secondary_security_level(self) -> int | None:
        levels = list(self._security_families)
        if len(levels) >= 2:
            return int(levels[1]) & 0x7F
        return self._primary_security_level()

    def _required_security_level_for_did(self, did: int) -> int | None:
        if did == 0xF199:
            return self._primary_security_level()
        if did == 0xF1A0:
            return self._secondary_security_level()
        return None

    def _required_security_level_for_routine(self, routine_id: int) -> int | None:
        if routine_id != 0x0203:
            return None
        return self._secondary_security_level()

    def _handle_security_access(self, state: ClientState, data: bytes) -> bytes:
        if len(data) < 2:
            return _nrc(0x27, 0x13)
        sub_function = data[1]
        family = self._security_family(sub_function)
        if family is None:
            return _nrc(0x27, 0x12)
        if state.session != self._privileged_session:
            return _nrc(0x27, 0x7F)

        seed_subfunction = int(family["seed_subfunction"])
        key_subfunction = int(family["key_subfunction"])
        seed_value = bytes(family["seed"])
        mask_value = bytes(family["mask"])
        now = time.monotonic()
        if now < float(state.lockout_until_by_level.get(seed_subfunction, 0.0) or 0.0):
            return _nrc(0x27, 0x36)

        if sub_function == seed_subfunction:
            state.pending_seed_subfunction = seed_subfunction
            return _positive(0x27, bytes((sub_function,)) + seed_value)

        if sub_function != key_subfunction:
            return _nrc(0x27, 0x12)
        if len(data) != 2 + len(seed_value):
            return _nrc(0x27, 0x13)
        if state.pending_seed_subfunction != seed_subfunction:
            return _nrc(0x27, 0x24)

        expected_key = _xor_bytes(seed_value, mask_value)
        provided_key = data[2:]
        state.pending_seed_subfunction = None
        if provided_key != expected_key:
            state.unlocked_levels.discard(seed_subfunction)
            failure_count = int(state.failed_security_attempts.get(seed_subfunction, 0) or 0) + 1
            if failure_count >= self._max_security_failures:
                state.failed_security_attempts[seed_subfunction] = 0
                state.lockout_until_by_level[seed_subfunction] = now + self._lockout_s
                return _nrc(0x27, 0x36)
            state.failed_security_attempts[seed_subfunction] = failure_count
            return _nrc(0x27, 0x35)

        state.unlocked_levels.add(seed_subfunction)
        state.failed_security_attempts[seed_subfunction] = 0
        state.lockout_until_by_level[seed_subfunction] = 0.0
        return _positive(0x27, bytes((sub_function,)))

    def _handle_read_did(self, state: ClientState, data: bytes) -> bytes:
        if len(data) < 3 or len(data) % 2 == 0:
            return _nrc(0x22, 0x13)

        payload = bytearray()
        for index in range(1, len(data), 2):
            did = (data[index] << 8) | data[index + 1]
            value = self._read_did_value(state, did)
            if value is None:
                return _nrc(0x22, 0x31)
            if value == b"__SESSION__":
                return _nrc(0x22, 0x7F)
            if value == b"__SECURITY__":
                return _nrc(0x22, 0x33)
            payload.extend(data[index:index + 2])
            payload.extend(value)
        return _positive(0x22, bytes(payload))

    def _read_did_value(self, state: ClientState, did: int) -> bytes | None:
        if did == 0xF186:
            return bytes((state.session,))
        if did == 0xF187:
            return DEFAULT_PART_NUMBER
        if did == 0xF188:
            return DEFAULT_SW_NUMBER
        if did == 0xF190:
            return DEFAULT_VIN
        if did == 0xF199:
            if state.session != self._privileged_session:
                return b"__SESSION__"
            required_level = self._required_security_level_for_did(did)
            if required_level is not None and required_level not in state.unlocked_levels:
                return b"__SECURITY__"
            return state.did_store[0xF199]
        if did == 0xF1A0:
            if state.session != self._privileged_session:
                return b"__SESSION__"
            required_level = self._required_security_level_for_did(did)
            if required_level is not None and required_level not in state.unlocked_levels:
                return b"__SECURITY__"
            return b"\x42\x10"
        return None

    def _handle_write_did(self, state: ClientState, data: bytes) -> bytes:
        if len(data) < 4:
            return _nrc(0x2E, 0x13)
        did = (data[1] << 8) | data[2]
        if did != 0xF199:
            return _nrc(0x2E, 0x31)
        if state.session != self._privileged_session:
            return _nrc(0x2E, 0x7F)
        required_level = self._required_security_level_for_did(did)
        if required_level is not None and required_level not in state.unlocked_levels:
            return _nrc(0x2E, 0x33)
        if len(data) != 5:
            return _nrc(0x2E, 0x13)
        value = bytes(data[3:])
        if value == state.did_store[0xF199]:
            return _nrc(0x2E, 0x22)
        if value in {b"\x00\x00", b"\xFF\xFF"}:
            return _nrc(0x2E, 0x31)
        if value == b"\xDE\xAD":
            return _nrc(0x2E, 0x72)
        state.did_store[0xF199] = value
        state.routine_result = bytes((value[0] ^ 0x5A, value[1] ^ 0xA5))
        return _positive(0x2E, data[1:3])

    def _handle_routine_control(self, state: ClientState, data: bytes) -> bytes:
        if len(data) < 4:
            return _nrc(0x31, 0x13)
        sub_function = data[1] & 0x7F
        routine_id = (data[2] << 8) | data[3]
        option_record = bytes(data[4:])
        if routine_id != 0x0203:
            return _nrc(0x31, 0x31)
        if state.session != self._privileged_session:
            return _nrc(0x31, 0x7F)
        required_level = self._required_security_level_for_routine(routine_id)
        if required_level is not None and required_level not in state.unlocked_levels:
            return _nrc(0x31, 0x33)

        if sub_function == 0x01:
            if state.routine_running:
                return _nrc(0x31, 0x24)
            if len(option_record) > 1:
                return _nrc(0x31, 0x13)
            if option_record == b"\x00":
                return _nrc(0x31, 0x31)
            if state.did_store[0xF199] == b"\xBA\xAD":
                return _nrc(0x31, 0x72)
            state.routine_running = True
            if option_record == b"\x01":
                state.routine_result = bytes(reversed(state.did_store[0xF199]))
            elif option_record == b"\x02":
                state.routine_result = bytes((state.did_store[0xF199][0], state.did_store[0xF199][0]))
            else:
                state.routine_result = bytes((state.did_store[0xF199][0] ^ 0x5A, state.did_store[0xF199][1] ^ 0xA5))
            return _positive(0x31, data[1:4] + b"\x00")
        if sub_function == 0x02:
            if not state.routine_running:
                return _nrc(0x31, 0x22)
            state.routine_running = False
            return _positive(0x31, data[1:4] + b"\x00")
        if sub_function == 0x03:
            if not state.routine_running:
                return _nrc(0x31, 0x22)
            return _positive(0x31, data[1:4] + state.routine_result)
        return _nrc(0x31, 0x12)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stateful UDS simulator over UDP.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=17001)
    parser.add_argument("--response-delay-ms", type=int, default=0)
    parser.add_argument("--negative-response-delay-ms", type=int, default=0)
    parser.add_argument("--s3-timeout-s", type=float, default=3.0)
    parser.add_argument("--privileged-session", type=lambda value: int(str(value), 0), default=0x03)
    parser.add_argument("--primary-seed-subfunction", type=lambda value: int(str(value), 0), default=0x01)
    parser.add_argument("--primary-key-subfunction", type=lambda value: int(str(value), 0), default=0x02)
    parser.add_argument("--security-mask-hex", default=DEFAULT_SECURITY_MASK.hex())
    parser.add_argument("--secondary-seed-subfunction", type=lambda value: int(str(value), 0), default=0x03)
    parser.add_argument("--secondary-key-subfunction", type=lambda value: int(str(value), 0), default=0x04)
    parser.add_argument("--secondary-security-seed-hex", default=DEFAULT_SECONDARY_SEED.hex())
    parser.add_argument("--secondary-security-mask-hex", default=DEFAULT_SECONDARY_MASK.hex())
    parser.add_argument("--multi-security-levels", action="store_true")
    parser.add_argument("--max-security-failures", type=int, default=3)
    parser.add_argument("--lockout-s", type=float, default=2.0)
    parser.add_argument("--ready-file")
    parser.add_argument("--honor-suppress-response", action="store_true")
    return parser.parse_args(argv)


def _write_ready_file(path_value: str | None, host: str, port: int) -> None:
    if not path_value:
        return
    path = Path(path_value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{host}:{port}\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv or sys.argv[1:])
    simulator = UdsUdpSimulator(
        host=str(args.host),
        port=int(args.port),
        response_delay_ms=int(args.response_delay_ms),
        negative_response_delay_ms=int(args.negative_response_delay_ms),
        s3_timeout_s=float(args.s3_timeout_s),
        privileged_session=int(args.privileged_session),
        primary_seed_subfunction=int(args.primary_seed_subfunction),
        primary_key_subfunction=int(args.primary_key_subfunction),
        security_mask=bytes.fromhex(str(args.security_mask_hex)),
        secondary_seed_subfunction=int(args.secondary_seed_subfunction),
        secondary_key_subfunction=int(args.secondary_key_subfunction),
        secondary_security_seed=bytes.fromhex(str(args.secondary_security_seed_hex)),
        secondary_security_mask=bytes.fromhex(str(args.secondary_security_mask_hex)),
        multi_security_levels=bool(args.multi_security_levels),
        max_security_failures=int(args.max_security_failures),
        lockout_s=float(args.lockout_s),
        honor_suppress_response=bool(args.honor_suppress_response),
    )

    simulator.bind()
    signal.signal(signal.SIGTERM, simulator.stop)
    signal.signal(signal.SIGINT, simulator.stop)
    _write_ready_file(args.ready_file, str(args.host), int(args.port))
    print(f"uds_udp_simulator listening on {args.host}:{args.port}", flush=True)
    simulator.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

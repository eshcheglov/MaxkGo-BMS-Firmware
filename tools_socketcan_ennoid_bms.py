#!/usr/bin/env python3
"""SocketCAN utility for ENNOID/DieBieMS/VESC-compatible BMS firmware.

- Uses VESC-style extended CAN IDs by default (packet_id in bits 15..8, destination in 7..0)
- Supports firmware COMM forwarding over CAN_PACKET_FILL/PROCESS
- Decodes periodic EBMS and VESC BMS status packets to human-readable output
"""

from __future__ import annotations

import argparse
import select
import socket
import struct
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

CAN_EFF_FLAG = 0x80000000
CAN_EFF_MASK = 0x1FFFFFFF

COMM_EBMS_STORE_CONF = 150
COMM_EBMS_GET_CELLS = 151
COMM_EBMS_GET_AUX = 152
COMM_EBMS_GET_EXP_TEMP = 153
COMM_EBMS_SET_MCCONF = 154
COMM_EBMS_GET_MCCONF = 155
COMM_EBMS_GET_MCCONF_DEFAULT = 156
COMM_EBMS_GET_VALUES = 157
COMM_FW_VERSION = 0

CAN_PACKET_FILL_RX_BUFFER = 5
CAN_PACKET_FILL_RX_BUFFER_LONG = 6
CAN_PACKET_PROCESS_RX_BUFFER = 7
CAN_PACKET_PROCESS_SHORT_BUFFER = 8
CAN_PACKET_PING = 17
CAN_PACKET_PONG = 18

CAN_PACKET_BMS_V_TOT = 38
CAN_PACKET_BMS_I = 39
CAN_PACKET_BMS_AH_WH = 40
CAN_PACKET_BMS_V_CELL = 41
CAN_PACKET_BMS_BAL = 42
CAN_PACKET_BMS_TEMPS = 43
CAN_PACKET_BMS_HUM = 44
CAN_PACKET_BMS_SOC_SOH_TEMP_STAT = 45

CAN_PACKET_EBMS_STATUS_MAIN_IV = 70
CAN_PACKET_EBMS_STATUS_CELLVOLTAGE = 71
CAN_PACKET_EBMS_STATUS_THROTTLE_CH_DISCH_BOOL = 72

CAN_ID_STYLE_MAP = {"vesc": 0, "ennoid": 0, "diebiems": 0, "foiler": 1}
STATUS_PROTO_MAP = {"none": 0, "diebie": 1, "mg": 2, "vesc": 3}


# Field types from COMM_EBMS_SET_MCCONF order, up to emitStatusProtocol.
MCCONF_PREFIX_TYPES = [
    "u8", "u8", "u8", "f32a", "f32a", "f32a", "f32a", "f32a", "f32a", "f32a", "u8", "f32a", "f32a", "f32a", "f32a",
    "u8", "u8", "u8", "u8", "f32a", "f32a", "i16", "f32a", "f32a", "f32a", "f32a", "u8", "u8", "u32", "u8", "u32",
    "f32a", "u32", "f32a", "u32", "u32", "f32a", "f32a", "u32", "f32a", "u32", "f32a", "f32a", "f32a", "f32a",
    "f32a", "f32a", "f32a", "f32a", "u32", "u32", "u32", "u32", "u8", "u8", "u8", "f32a", "u32", "u32", "u8",
    "u8", "u8", "u8", "u8", "u8",
]


def crc16(data: bytes) -> int:
    cksum = 0
    for b in data:
        cksum ^= b << 8
        for _ in range(8):
            cksum = ((cksum << 1) ^ 0x1021) & 0xFFFF if (cksum & 0x8000) else ((cksum << 1) & 0xFFFF)
    return cksum


def f32_auto_decode(data: bytes, idx: int) -> Tuple[float, int]:
    res = struct.unpack_from(">I", data, idx)[0]
    idx += 4
    e = (res >> 23) & 0xFF
    sig_i = res & 0x7FFFFF
    neg = bool(res & 0x80000000)
    sig = 0.0
    if e != 0 or sig_i != 0:
        sig = (sig_i / (8388608.0 * 2.0)) + 0.5
        e -= 126
    if neg:
        sig = -sig
    return (sig * (2.0 ** e), idx)


@dataclass
class CanFrame:
    can_id: int
    data: bytes
    is_ext: bool


class SocketCan:
    def __init__(self, iface: str):
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.sock.bind((iface,))

    def send_ext(self, ext_id: int, data: bytes) -> None:
        can_id = (ext_id & CAN_EFF_MASK) | CAN_EFF_FLAG
        frame = struct.pack("=IB3x8s", can_id, len(data), data.ljust(8, b"\x00"))
        self.sock.send(frame)

    def recv(self, timeout: float = 0.1) -> Optional[CanFrame]:
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return None
        raw = self.sock.recv(16)
        can_id, dlc, payload = struct.unpack("=IB3x8s", raw)
        is_ext = bool(can_id & CAN_EFF_FLAG)
        return CanFrame(can_id & CAN_EFF_MASK, payload[:dlc], is_ext)


def build_ext_id(dest: int, packet: int, style: int = 0) -> int:
    return (dest | (packet << 8)) if style == 0 else ((dest << 8) | packet)


def split_ext_id(eid: int, style: int = 0) -> Tuple[int, int]:
    return ((eid & 0xFF), ((eid >> 8) & 0xFF)) if style == 0 else (((eid >> 8) & 0xFF), (eid & 0xFF))


class CommOverCan:
    def __init__(self, can: SocketCan, bms_id: int, host_id: int, style: int):
        self.can, self.bms_id, self.host_id, self.style = can, bms_id, host_id, style

    def _send_payload(self, payload: bytes) -> None:
        if len(payload) <= 6:
            msg = bytes([self.host_id, 0]) + payload
            self.can.send_ext(build_ext_id(self.bms_id, CAN_PACKET_PROCESS_SHORT_BUFFER, self.style), msg)
            return

        end_a = 0
        for i in range(0, len(payload), 7):
            if i > 255:
                break
            end_a = i + 7
            chunk = payload[i:i + 7]
            self.can.send_ext(build_ext_id(self.bms_id, CAN_PACKET_FILL_RX_BUFFER, self.style), bytes([i]) + chunk)

        for i in range(end_a, len(payload), 6):
            chunk = payload[i:i + 6]
            self.can.send_ext(
                build_ext_id(self.bms_id, CAN_PACKET_FILL_RX_BUFFER_LONG, self.style),
                bytes([(i >> 8) & 0xFF, i & 0xFF]) + chunk,
            )

        c = crc16(payload)
        tail = bytes([self.host_id, 0, (len(payload) >> 8) & 0xFF, len(payload) & 0xFF, (c >> 8) & 0xFF, c & 0xFF])
        self.can.send_ext(build_ext_id(self.bms_id, CAN_PACKET_PROCESS_RX_BUFFER, self.style), tail)

    def transact(self, payload: bytes, timeout: float = 1.0) -> bytes:
        self._send_payload(payload)
        rx = bytearray(2048)
        deadline = time.time() + timeout
        while time.time() < deadline:
            fr = self.can.recv(0.1)
            if not fr or not fr.is_ext:
                continue
            dest, pkt = split_ext_id(fr.can_id, self.style)
            if dest != self.host_id:
                continue
            d = fr.data
            if pkt == CAN_PACKET_PROCESS_SHORT_BUFFER and len(d) >= 3:
                return bytes(d[2:])
            if pkt == CAN_PACKET_FILL_RX_BUFFER and len(d) >= 2:
                rx[d[0]:d[0] + len(d) - 1] = d[1:]
            elif pkt == CAN_PACKET_FILL_RX_BUFFER_LONG and len(d) >= 3:
                i = (d[0] << 8) | d[1]
                rx[i:i + len(d) - 2] = d[2:]
            elif pkt == CAN_PACKET_PROCESS_RX_BUFFER and len(d) >= 6:
                ln = (d[2] << 8) | d[3]
                want = (d[4] << 8) | d[5]
                res = bytes(rx[:ln])
                if crc16(res) != want:
                    raise RuntimeError("CRC mismatch in response")
                return res
        raise TimeoutError("No COMM response from BMS")


def _idx_after_prefix(types: List[str]) -> Dict[str, int]:
    size_map = {"u8": 1, "i16": 2, "u32": 4, "f32a": 4}
    idx = sum(size_map[t] for t in types)
    # In current firmware order these are the last 5 fields of the prefix.
    tail_start = idx - 5
    return {
        "CANID": tail_start,
        "CANIDStyle": tail_start + 1,
        "canBusSpeed": tail_start + 2,
        "emitStatusOverCAN": tail_start + 3,
        "emitStatusProtocol": tail_start + 4,
    }


def decode_ebms_values(p: bytes) -> str:
    if len(p) < 50:
        raise ValueError(f"Unexpected COMM_EBMS_GET_VALUES payload length: {len(p)}")
    i = 1
    pv, pc = struct.unpack_from(">ii", p, i); i += 8
    soc = p[i]; i += 1
    cvh, cva, cvl, cmm = struct.unpack_from(">iiii", p, i); i += 16
    lv, li, chv, tbh, tba, tbl, tbmsh, tbmsa, tbmsl, hum = struct.unpack_from(">hhhhhhhhhh", p, i); i += 20
    op, bal, fault, canid = p[i], p[i+1], p[i+2], p[i+3]
    return (f"PACK: {pv/1e3:.3f}V {pc/1e3:.3f}A | SoC {soc}% | Cell L/A/H {cvl/1e3:.3f}/{cva/1e3:.3f}/{cvh/1e3:.3f}V "
            f"(Δ {cmm/1e3:.3f}V) | Load {lv/10:.1f}V {li/10:.1f}A | Charger {chv/10:.1f}V | "
            f"Temp batt H/A/L {tbh/10:.1f}/{tba/10:.1f}/{tbl/10:.1f}°C | Temp BMS H/A/L {tbmsh/10:.1f}/{tbmsa/10:.1f}/{tbmsl/10:.1f}°C | "
            f"RH {hum/10:.1f}% | op={op} bal={bal} fault={fault} canid={canid}")


def monitor(can: SocketCan, bms_id: int, style: int, timeout: float) -> None:
    end = time.time() + timeout if timeout > 0 else 1e18
    print("Listening... Ctrl+C to stop")
    while time.time() < end:
        fr = can.recv(0.5)
        if not fr or not fr.is_ext:
            continue
        dest, pkt = split_ext_id(fr.can_id, style)
        d = fr.data
        if dest != bms_id:
            continue
        if pkt == CAN_PACKET_EBMS_STATUS_MAIN_IV and len(d) == 8:
            v, i = struct.unpack(">ii", d)
            print(f"EBMS_MAIN_IV: pack={v/1e5:.3f}V current={i/1e5:.3f}A")
        elif pkt == CAN_PACKET_EBMS_STATUS_CELLVOLTAGE and len(d) == 8:
            lo, hi = struct.unpack(">ii", d)
            print(f"EBMS_CELL: low={lo/1e5:.4f}V high={hi/1e5:.4f}V")
        elif pkt == CAN_PACKET_EBMS_STATUS_THROTTLE_CH_DISCH_BOOL and len(d) == 8:
            lv, soc_ah, soc, tch, tdis, flags = struct.unpack(">hhBBBB", d)
            print(f"EBMS_FAST: loadV={lv/1e2:.2f}V socAh={soc_ah/1e2:.2f} SoC={soc}% ch={tch*10}% dch={tdis*10}% flags=0b{flags:08b}")
        elif pkt == CAN_PACKET_BMS_SOC_SOH_TEMP_STAT and len(d) == 8:
            vmin, vmax = struct.unpack_from(">hh", d, 0)
            print(f"VESC_SOC: vmin={vmin/1e3:.3f}V vmax={vmax/1e3:.3f}V soc={d[4]/255*100:.1f}% tmax={struct.unpack('b', d[6:7])[0]}C stat=0b{d[7]:08b}")


def main() -> None:
    ap = argparse.ArgumentParser(description="ENNOID BMS SocketCAN tool")
    ap.add_argument("--iface", default="can0")
    ap.add_argument("--bms-id", type=int, default=3)
    ap.add_argument("--host-id", type=int, default=200)
    ap.add_argument("--canid-style", default="vesc", choices=["vesc", "ennoid", "diebiems", "foiler"])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ping")
    sub.add_parser("get-values")
    sub.add_parser("get-cells")
    sub.add_parser("get-aux")
    sub.add_parser("get-conf")
    setp = sub.add_parser("set-can-config")
    setp.add_argument("--device-can-id", type=int, default=3)
    setp.add_argument("--status-proto", default="vesc", choices=["none", "diebie", "mg", "vesc"])
    setp.add_argument("--emit-status", type=int, choices=[0, 1], default=1)
    setp.add_argument("--bus-speed", type=int, choices=[0, 1, 2], default=None, help="0=125k,1=250k,2=500k")
    quick = sub.add_parser("apply-requested-config")
    quick.add_argument("--device-can-id", type=int, default=3)
    mon = sub.add_parser("monitor")
    mon.add_argument("--seconds", type=float, default=0)
    args = ap.parse_args()

    style = CAN_ID_STYLE_MAP[args.canid_style]
    can = SocketCan(args.iface)
    comm = CommOverCan(can, args.bms_id, args.host_id, style)

    if args.cmd == "monitor":
        monitor(can, args.bms_id, style, args.seconds)
        return

    if args.cmd == "ping":
        can.send_ext(build_ext_id(args.bms_id, CAN_PACKET_PING, style), bytes([args.host_id]))
        t_end = time.time() + 1.0
        while time.time() < t_end:
            fr = can.recv(0.2)
            if not fr or not fr.is_ext:
                continue
            dest, pkt = split_ext_id(fr.can_id, style)
            if dest == args.host_id and pkt == CAN_PACKET_PONG:
                print(f"PONG: sender={fr.data[0]} hw_type={fr.data[1] if len(fr.data)>1 else 'n/a'}")
                return
        raise TimeoutError("No PONG")

    if args.cmd == "get-values":
        r = comm.transact(bytes([COMM_EBMS_GET_VALUES]))
        print(decode_ebms_values(r))
    elif args.cmd == "get-cells":
        r = comm.transact(bytes([COMM_EBMS_GET_CELLS]))
        n = r[1]
        vals = [struct.unpack_from(">h", r, 2 + i * 2)[0] / 1e3 for i in range(n)]
        print(f"Cells ({n}): " + ", ".join(f"{i+1}:{v:.3f}V" for i, v in enumerate(vals)))
    elif args.cmd == "get-aux":
        r = comm.transact(bytes([COMM_EBMS_GET_AUX]))
        n = r[1]
        vals = [struct.unpack_from(">h", r, 2 + i * 2)[0] / 1e1 for i in range(n)]
        print(f"Aux/Temp ({n}): " + ", ".join(f"{i+1}:{v:.1f}" for i, v in enumerate(vals)))
    elif args.cmd == "get-conf":
        r = comm.transact(bytes([COMM_EBMS_GET_MCCONF]))
        cfg = r[1:]
        off = _idx_after_prefix(MCCONF_PREFIX_TYPES)
        print(f"Config bytes: {len(cfg)}")
        print(f"CANID={cfg[off['CANID']]} CANIDStyle={cfg[off['CANIDStyle']]} canBusSpeed={cfg[off['canBusSpeed']]} emitStatusOverCAN={cfg[off['emitStatusOverCAN']]} emitStatusProtocol={cfg[off['emitStatusProtocol']]}")
    elif args.cmd == "apply-requested-config":
        # Preset requested by user: CANID Style ENNOID/DiebieMS/VESC, Status Protocol VESC.
        r = comm.transact(bytes([COMM_EBMS_GET_MCCONF]))
        cfg = bytearray(r[1:])
        off = _idx_after_prefix(MCCONF_PREFIX_TYPES)
        cfg[off["CANID"]] = args.device_can_id & 0xFF
        cfg[off["CANIDStyle"]] = 0
        cfg[off["emitStatusOverCAN"]] = 1
        cfg[off["emitStatusProtocol"]] = STATUS_PROTO_MAP["vesc"]
        comm.transact(bytes([COMM_EBMS_SET_MCCONF]) + bytes(cfg))
        comm.transact(bytes([COMM_EBMS_STORE_CONF]))
        print(f"Applied requested config: CANID={args.device_can_id}, CANIDStyle=ENNOID/DiebieMS/VESC, CAN Status Protocol=VESC")
    elif args.cmd == "set-can-config":
        r = comm.transact(bytes([COMM_EBMS_GET_MCCONF]))
        cfg = bytearray(r[1:])
        off = _idx_after_prefix(MCCONF_PREFIX_TYPES)
        cfg[off["CANID"]] = args.device_can_id & 0xFF
        cfg[off["CANIDStyle"]] = 0  # ENNOID/DiebieMS/VESC -> VESC style in firmware
        if args.bus_speed is not None:
            cfg[off["canBusSpeed"]] = args.bus_speed
        cfg[off["emitStatusOverCAN"]] = args.emit_status
        cfg[off["emitStatusProtocol"]] = STATUS_PROTO_MAP[args.status_proto]

        comm.transact(bytes([COMM_EBMS_SET_MCCONF]) + bytes(cfg))
        comm.transact(bytes([COMM_EBMS_STORE_CONF]))
        print("CAN config updated and stored.")
        print(f"Applied: CANID={args.device_can_id}, CANIDStyle=VESC(ENNOID/DiebieMS compatible), emitStatusProtocol={args.status_proto.upper()}")


if __name__ == "__main__":
    main()

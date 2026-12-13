"""Minimal Modbus/TCP server and client (Python standard library only).

Implements function codes 1, 2, 3, 4, 5, 6, 15, 16 as specified in the
Modbus Application Protocol Specification V1.1b3 and the Modbus Messaging on
TCP/IP Implementation Guide V1.0b. Written for the EAAI testbed so that every
request can be logged with its source address and a block list can be enforced
without depending on a third-party library whose API changes between releases.
"""
import asyncio
import struct
import time

FC_READ_COILS = 1
FC_READ_DISCRETE = 2
FC_READ_HOLDING = 3
FC_READ_INPUT = 4
FC_WRITE_COIL = 5
FC_WRITE_REGISTER = 6
FC_WRITE_COILS = 15
FC_WRITE_REGISTERS = 16

EXC_ILLEGAL_FUNCTION = 1
EXC_ILLEGAL_ADDRESS = 2
EXC_ILLEGAL_VALUE = 3


class DataModel:
    """Four Modbus tables with fixed sizes."""

    def __init__(self, n_coils=16, n_discrete=16, n_holding=16, n_input=16):
        self.coils = [0] * n_coils
        self.discrete = [0] * n_discrete
        self.holding = [0] * n_holding
        self.input = [0] * n_input


def _pack_bits(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def _unpack_bits(data, count):
    return [(data[i // 8] >> (i % 8)) & 1 for i in range(count)]


class ModbusServer:
    """Asyncio Modbus/TCP server.

    on_request(info) is called for every request with a dict:
      t, src_ip, src_port, unit, fc, addr, count, values, status
    status is one of: ok, exception:<code>, blocked
    is_blocked(src_ip) -> bool decides whether a source is dropped.
    on_write(table, addr, values, src_ip) is called after a successful write.
    """

    def __init__(self, model, host="0.0.0.0", port=502, on_request=None,
                 is_blocked=None, on_write=None):
        self.model = model
        self.host = host
        self.port = port
        self.on_request = on_request or (lambda info: None)
        self.is_blocked = is_blocked or (lambda ip: False)
        self.on_write = on_write or (lambda table, addr, values, ip: None)
        self._server = None

    async def start(self):
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        return self._server

    async def _handle(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        ip, port = peer[0], peer[1]
        try:
            while True:
                if self.is_blocked(ip):
                    self.on_request({"t": time.time(), "src_ip": ip, "src_port": port,
                                     "unit": -1, "fc": -1, "addr": -1, "count": 0,
                                     "values": "", "status": "blocked"})
                    break
                header = await reader.readexactly(7)
                tid, pid, length, unit = struct.unpack(">HHHB", header)
                if pid != 0 or length < 2 or length > 254:
                    break
                pdu = await reader.readexactly(length - 1)
                if self.is_blocked(ip):
                    self.on_request({"t": time.time(), "src_ip": ip, "src_port": port,
                                     "unit": unit, "fc": pdu[0], "addr": -1, "count": 0,
                                     "values": "", "status": "blocked"})
                    break
                resp, info = self._process(pdu)
                info.update({"t": time.time(), "src_ip": ip, "src_port": port, "unit": unit})
                self.on_request(info)
                writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def _exc(self, fc, code, info):
        info["status"] = f"exception:{code}"
        return bytes([fc | 0x80, code]), info

    def _process(self, pdu):
        m = self.model
        fc = pdu[0]
        info = {"fc": fc, "addr": -1, "count": 0, "values": "", "status": "ok"}
        try:
            if fc in (FC_READ_COILS, FC_READ_DISCRETE, FC_READ_HOLDING, FC_READ_INPUT):
                addr, count = struct.unpack(">HH", pdu[1:5])
                info.update(addr=addr, count=count)
                table = {FC_READ_COILS: m.coils, FC_READ_DISCRETE: m.discrete,
                         FC_READ_HOLDING: m.holding, FC_READ_INPUT: m.input}[fc]
                if count < 1 or addr + count > len(table):
                    return self._exc(fc, EXC_ILLEGAL_ADDRESS, info)
                vals = table[addr:addr + count]
                if fc in (FC_READ_COILS, FC_READ_DISCRETE):
                    data = _pack_bits(vals)
                else:
                    data = struct.pack(f">{count}H", *[v & 0xFFFF for v in vals])
                return bytes([fc, len(data)]) + data, info
            if fc == FC_WRITE_COIL:
                addr, raw = struct.unpack(">HH", pdu[1:5])
                info.update(addr=addr, count=1, values=str(raw))
                if raw not in (0x0000, 0xFF00):
                    return self._exc(fc, EXC_ILLEGAL_VALUE, info)
                if addr >= len(m.coils):
                    return self._exc(fc, EXC_ILLEGAL_ADDRESS, info)
                m.coils[addr] = 1 if raw == 0xFF00 else 0
                info["values"] = str(m.coils[addr])
                self.on_write("coils", addr, [m.coils[addr]], None)
                return pdu[:5], info
            if fc == FC_WRITE_REGISTER:
                addr, val = struct.unpack(">HH", pdu[1:5])
                info.update(addr=addr, count=1, values=str(val))
                if addr >= len(m.holding):
                    return self._exc(fc, EXC_ILLEGAL_ADDRESS, info)
                m.holding[addr] = val
                self.on_write("holding", addr, [val], None)
                return pdu[:5], info
            if fc == FC_WRITE_COILS:
                addr, count, nbytes = struct.unpack(">HHB", pdu[1:6])
                info.update(addr=addr, count=count)
                if addr + count > len(m.coils) or nbytes != (count + 7) // 8:
                    return self._exc(fc, EXC_ILLEGAL_ADDRESS, info)
                bits = _unpack_bits(pdu[6:6 + nbytes], count)
                m.coils[addr:addr + count] = bits
                info["values"] = "|".join(map(str, bits))
                self.on_write("coils", addr, bits, None)
                return bytes([fc]) + struct.pack(">HH", addr, count), info
            if fc == FC_WRITE_REGISTERS:
                addr, count, nbytes = struct.unpack(">HHB", pdu[1:6])
                info.update(addr=addr, count=count)
                if addr + count > len(m.holding) or nbytes != 2 * count:
                    return self._exc(fc, EXC_ILLEGAL_ADDRESS, info)
                vals = list(struct.unpack(f">{count}H", pdu[6:6 + nbytes]))
                m.holding[addr:addr + count] = vals
                info["values"] = "|".join(map(str, vals))
                self.on_write("holding", addr, vals, None)
                return bytes([fc]) + struct.pack(">HH", addr, count), info
            return self._exc(fc, EXC_ILLEGAL_FUNCTION, info)
        except struct.error:
            return self._exc(fc, EXC_ILLEGAL_VALUE, info)


class ModbusError(Exception):
    pass


class ModbusClient:
    """Asyncio Modbus/TCP client with one persistent connection."""

    def __init__(self, host, port=502, unit=1, timeout=2.0):
        self.host, self.port, self.unit, self.timeout = host, port, unit, timeout
        self._r = self._w = None
        self._tid = 0
        self._lock = asyncio.Lock()

    async def connect(self):
        self._r, self._w = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), self.timeout)

    async def close(self):
        if self._w:
            try:
                self._w.close()
                await self._w.wait_closed()
            except Exception:
                pass
        self._r = self._w = None

    async def _call(self, pdu):
        async with self._lock:
            if self._w is None:
                await self.connect()
            self._tid = (self._tid + 1) & 0xFFFF
            try:
                self._w.write(struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit) + pdu)
                await self._w.drain()
                header = await asyncio.wait_for(self._r.readexactly(7), self.timeout)
                tid, _, length, _ = struct.unpack(">HHHB", header)
                resp = await asyncio.wait_for(self._r.readexactly(length - 1), self.timeout)
            except Exception as exc:
                await self.close()
                raise ModbusError(f"connection: {exc!r}") from exc
            if tid != self._tid:
                await self.close()
                raise ModbusError("transaction id mismatch")
            if resp[0] & 0x80:
                raise ModbusError(f"exception code {resp[1]}")
            return resp

    async def _read(self, fc, addr, count):
        resp = await self._call(struct.pack(">BHH", fc, addr, count))
        data = resp[2:2 + resp[1]]
        if fc in (FC_READ_COILS, FC_READ_DISCRETE):
            return _unpack_bits(data, count)
        return list(struct.unpack(f">{count}H", data))

    async def read_coils(self, addr, count):
        return await self._read(FC_READ_COILS, addr, count)

    async def read_discrete(self, addr, count):
        return await self._read(FC_READ_DISCRETE, addr, count)

    async def read_holding(self, addr, count):
        return await self._read(FC_READ_HOLDING, addr, count)

    async def read_input(self, addr, count):
        return await self._read(FC_READ_INPUT, addr, count)

    async def write_coil(self, addr, value):
        await self._call(struct.pack(">BHH", FC_WRITE_COIL, addr, 0xFF00 if value else 0))

    async def write_register(self, addr, value):
        await self._call(struct.pack(">BHH", FC_WRITE_REGISTER, addr, value & 0xFFFF))

    async def write_registers(self, addr, values):
        pdu = struct.pack(f">BHHB{len(values)}H", FC_WRITE_REGISTERS, addr,
                          len(values), 2 * len(values), *values)
        await self._call(pdu)

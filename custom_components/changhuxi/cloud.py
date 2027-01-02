"""Xlink v5 cloud MQTT transport recovered from Changhuxi v1.3.3 APK.

One connection per operation; commands never retry. No Android dependency.
"""

import logging
import secrets
import socket
import ssl
import struct
import threading
import time

_LOGGER = logging.getLogger(__name__)

CONNECT_TIMEOUT = 6
CONNECT_ATTEMPTS = 3


def string(value):
    data = value.encode()
    return struct.pack("!H", len(data)) + data


def tlv(kind, payload):
    return struct.pack("!HH", kind, len(payload)) + payload


def data_points(data):
    result = {}
    while data:
        if len(data) < 3:
            raise ValueError("truncated datapoint header")
        index, descriptor = struct.unpack("!BH", data[:3])
        length = descriptor & 4095
        if len(data) < 3 + length:
            raise ValueError("truncated datapoint value")
        if descriptor >> 12 != 10 or length != 4:
            raise ValueError("unexpected purifier datapoint type")
        result[index] = int.from_bytes(data[3 : 3 + length], "big", signed=True)
        data = data[3 + length :]
    return result


class ProtocolError(Exception):
    """Malformed or rejected Xlink message."""


class CloudAuthenticationError(ProtocolError):
    """Cloud identity is no longer valid."""


class ControlRejectedError(ConnectionError):
    """Device/cloud explicitly rejected a control request."""


class Client:
    def __init__(self, config, ssl_context=None):
        self.config = config
        self.reported = {}
        self.ssl_context = ssl_context
        self.socket = None
        self.mid = secrets.randbelow(65000) + 1
        self.points = {}
        self.last_control_confirmed = True

    def send(self, header, data):
        size = len(data)
        remaining = bytearray()
        while True:
            digit = size % 128
            size //= 128
            remaining.append(digit | (128 if size else 0))
            if not size:
                break
        self.socket.sendall(bytes([header]) + remaining + data)

    def read(self, size):
        data = b""
        while len(data) < size:
            chunk = self.socket.recv(size - len(data))
            if not chunk:
                raise ConnectionError("MQTT connection closed")
            data += chunk
        return data

    def receive(self):
        header = self.read(1)[0]
        size = 0
        for shift in range(0, 28, 7):
            digit = self.read(1)[0]
            size |= (digit & 127) << shift
            if not digit & 128:
                break
        else:
            raise ValueError("invalid MQTT remaining length")
        if size > 1048576:
            raise ValueError("oversized MQTT frame")
        data = self.read(size)
        if header >> 4 == 3:
            if len(data) < 2:
                raise ValueError("truncated MQTT topic length")
            topic_length = int.from_bytes(data[:2], "big")
            if not topic_length or len(data) < 2 + topic_length:
                raise ValueError("truncated MQTT topic")
            topic = data[2 : 2 + topic_length].decode()
            offset = 2 + topic_length
            qos = (header >> 1) & 3
            if qos == 1:
                if len(data) < offset + 2:
                    raise ValueError("missing MQTT message identifier")
                self.send(0x40, data[offset : offset + 2])
                offset += 2
            elif qos:
                raise ValueError("unsupported MQTT QoS")
            payload = data[offset:]
            if topic == f"$6/{self.config.get('device_id')}":
                if len(payload) < 5:
                    raise ValueError("truncated datapoint push")
                kind, length = struct.unpack("!HH", payload[:4])
                if kind != 6 or length != len(payload) - 4 or payload[4] != 0x60:
                    raise ValueError("invalid datapoint push")
                self.reported.update(data_points(payload[5:]))
            return header, (topic, payload)
        return header, data

    def __enter__(self):
        try:
            return self.connect()
        except Exception:
            if self.socket:
                self.socket.close()
            raise

    def connect(self):
        c = self.config
        context = self.ssl_context or ssl.create_default_context()
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("MQTT requires certificate and hostname verification")
        # Do not transmit MQTT credentials until the verified TLS handshake succeeds.
        # Certificate or handshake failures propagate; there is no plaintext fallback.
        self.socket = self._open_socket(c, context)
        self.socket.settimeout(10)
        self.send(
            0x10,
            string("MQTT")
            + b"\x04\xc2\x00\x3c"
            + string("X:APP;A:4;V:2;" + ("RES:" + c["resource"] + ";" if c.get("resource") else ""))
            + string(str(c["user_id"]))
            + string(c["password"]),
        )
        header, data = self.receive()
        if header != 0x20 or len(data) != 2:
            raise ConnectionError("Invalid MQTT connection acknowledgement")
        if data[1] in (4, 5):
            raise CloudAuthenticationError("MQTT authentication failed")
        if data != b"\x00\x00":
            raise ConnectionError("MQTT connection refused")
        device = c["device_id"]
        topics = [f"${kind}/{device}" for kind in ("6", "8", "a", "x", "y")]
        self.send(0x82, struct.pack("!H", self.mid) + b"".join(string(t) + b"\x01" for t in topics))
        while True:
            header, data = self.receive()
            if header == 0x90:
                if (
                    len(data) != 2 + len(topics)
                    or data[:2] != struct.pack("!H", self.mid)
                    or any(v not in (0, 1) for v in data[2:])
                ):
                    raise ConnectionError("MQTT subscription refused")
                break
        return self

    def __exit__(self, *args):
        if self.socket:
            try:
                self.send(0xE0, b"")
            except OSError:
                pass
            self.socket.close()

    def _open_socket(self, config, context):
        """Open the verified TLS connection, retrying only the connect phase.

        Nothing has been sent yet, so a retry here can never duplicate a command.
        The vendor cloud occasionally stalls a TCP/TLS handshake for ~10 s; a single
        attempt used to surface as a failed control or an unavailable sensor.
        """
        last_error = None
        for attempt in range(CONNECT_ATTEMPTS):
            raw = None
            try:
                raw = socket.create_connection(
                    (config["host"], config["port"]), timeout=CONNECT_TIMEOUT
                )
                return context.wrap_socket(raw, server_hostname=config["host"])
            except (OSError, ssl.SSLError) as err:
                last_error = err
                if raw is not None:
                    raw.close()
                if attempt + 1 < CONNECT_ATTEMPTS:
                    time.sleep(1 + attempt)
        raise last_error

    def request(self, kind, payload, expected):
        self.mid = self.mid % 65535 + 1
        request_id = self.mid
        packet = tlv(kind, struct.pack("!H", request_id) + payload)
        self.send(
            0x32,
            string(f"${kind:x}/{self.config['device_id']}")
            + struct.pack("!H", request_id)
            + packet,
        )
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            header, message = self.receive()
            if header >> 4 != 3:
                continue
            topic, data = message
            if len(data) < 4:
                continue
            packet_type, size = struct.unpack("!HH", data[:4])
            if size != len(data) - 4:
                raise ValueError("invalid Xlink TLV length")
            body = data[4:]
            if (
                packet_type == expected
                and topic == f"${expected:x}/{self.config['device_id']}"
                and len(body) >= 3
                and int.from_bytes(body[:2], "big") == request_id
            ):
                if body[2]:
                    raise ControlRejectedError(
                        f"Xlink device rejected request: {body[2]}"
                    )
                return body[3:]
        raise TimeoutError("Xlink response timed out")

    def get(self):
        body = self.request(9, b"\x80", 10)
        if not body:
            raise ValueError("missing datapoint flags")
        flag, body = body[0], body[1:]
        if flag & 128:
            if len(body) < 2:
                raise ValueError("missing Xlink device name length")
            length = int.from_bytes(body[:2], "big")
            if len(body) < 2 + length:
                raise ValueError("truncated Xlink device name")
            body = body[2 + length :]
        if not flag & 64:
            raise ValueError("response contains no datapoints")
        self.points = data_points(body)
        if self.points.get(31) not in (0, 1, 2):
            raise ValueError("response contains no valid purifier power state")
        return self.points

    def set(self, points):
        """Send once and reconcile like the app: ACK accepts, push/get confirms.

        A lost $6 push is not a failed operation. Once the $7 write has been
        accepted (or a fallback read shows it applied), return the best known
        state and let the coordinator fast-poll for the real reported values.
        """
        validate_control_points(points)
        baseline = self.get()
        changed = {k: v for k, v in points.items() if baseline.get(k) != v}
        if not changed:
            # The purifier already reports the requested values. Sending a no-op
            # command would never produce a confirmation push.
            self.last_control_confirmed = True
            return baseline
        self.reported.clear()
        payload = b"".join(
            struct.pack("!BHI", index, 0xA004, value) for index, value in points.items()
        )
        acked = False
        error = None
        try:
            # $8 response with result 0 is the command channel's acceptance.
            self.request(7, b"\x60" + payload, 8)
            acked = True
            # Give the device's normal $6 datapoint push a short chance.
            self._wait_for_points(points, timeout=2)
            self.last_control_confirmed = True
            return {**baseline, **self.reported}
        except ControlRejectedError:
            self.last_control_confirmed = False
            raise
        except (OSError, ValueError, ConnectionError) as err:
            error = err
        # The acknowledgement or push can be lost on a flaky cloud link even though
        # the command took effect. Ask the purifier for its datapoints and accept the
        # command only if they match what was requested.
        try:
            self.socket.settimeout(10)
            current = self.get()
        except (OSError, ValueError, ConnectionError) as read_err:
            self.last_control_confirmed = False
            if acked:
                # Accepted by the cloud/device channel, only the follow-up read failed.
                return {**baseline, **points}
            raise TimeoutError(
                "Purifier did not confirm the requested datapoints"
            ) from read_err
        if all(current.get(k) == v for k, v in points.items()):
            self.last_control_confirmed = True
            return current
        if acked:
            # ACKed but device has not reported the new value yet (mechanical delay /
            # delayed push). Publish the requested state optimistically and let the
            # coordinator's 2 s fast poll reconcile with the real device state.
            self.last_control_confirmed = False
            return {**current, **points}
        self.last_control_confirmed = False
        raise TimeoutError("Purifier did not confirm the requested datapoints") from error

    def _wait_for_points(self, points, timeout=15):
        deadline = time.monotonic() + timeout
        while not all(self.reported.get(k) == v for k, v in points.items()):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("No datapoint push confirmed the command")
            self.socket.settimeout(remaining)
            self.receive()



class _PendingRequest:
    """One in-flight Xlink request answered asynchronously by the reader thread."""

    __slots__ = ("event", "expected", "device_id", "result", "error")

    def __init__(self, expected, device_id):
        self.event = threading.Event()
        self.expected = expected
        self.device_id = device_id
        self.result = None
        self.error = None


class PersistentClient:
    """Long-lived MQTT session mirroring the Android app.

    The app keeps one TLS MQTT connection open, subscribes to ``$6/...`` device
    pushes and renders optimistic UI immediately when a control is tapped.  This
    class keeps that connection alive in a daemon thread, multiplexes Xlink
    request/response packets, and forwards every ``$6`` datapoint push to the
    coordinator so HA gets realtime state instead of waiting for a later poll.
    """

    def __init__(self, config, device_ids, ssl_context=None, on_push=None, on_state=None):
        self.config = config
        self.device_ids = [str(d) for d in device_ids]
        self.ssl_context = ssl_context
        self.on_push = on_push
        self.on_state = on_state
        self.socket = None
        self.points = {device_id: {} for device_id in self.device_ids}
        self.last_control_confirmed = {device_id: True for device_id in self.device_ids}
        self._send_lock = threading.Lock()
        self._lock = threading.RLock()
        self._pending = {}
        self._mid = secrets.randbelow(30000) + 1
        self._connected = threading.Event()
        self._closed = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self._ever_connected = False
        self._push_log_count = 0

    # ---- lifecycle -----------------------------------------------------
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._closed.clear()
        self._thread = threading.Thread(
            target=self._supervise, name="changhuxi-mqtt", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._closed.set()
        sock = self.socket
        self.socket = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._connected.clear()
        self._fail_pending(ConnectionError("MQTT session stopped"))
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _notify_state(self, connected):
        if self.on_state is None:
            return
        try:
            self.on_state(connected)
        except Exception:
            _LOGGER.exception("Changhuxi MQTT state callback failed")

    def _supervise(self):
        backoff = 0
        while not self._stop.is_set():
            if self._connected.is_set():
                # Wait for disconnect; send MQTT PINGREQ every 20 s while idle.
                try:
                    disconnected = self._closed.wait(20.0)
                except Exception:
                    disconnected = True
                if self._stop.is_set():
                    break
                if disconnected:
                    self._connected.clear()
                    self._notify_state(False)
                    backoff = 1
                    continue
                try:
                    self._send_frame(0xC0, b"")
                except Exception as err:
                    self._fail_connection(err)
                continue

            try:
                self._connect_once()
            except Exception as err:
                self._shutdown_socket()
                self._connected.clear()
                delay = backoff or 1
                if not isinstance(err, CloudAuthenticationError):
                    _LOGGER.warning(
                        "Changhuxi MQTT connection failed (%s); retrying in %ss",
                        type(err).__name__,
                        delay,
                    )
                self._stop.wait(delay)
                backoff = min(delay * 2, 30)
                continue

            backoff = 0
            self._connected.set()
            self._ever_connected = True
            _LOGGER.info("Changhuxi MQTT realtime connection established")
            self._notify_state(True)

    def _connect_once(self):
        c = self.config
        context = self.ssl_context or ssl.create_default_context()
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("MQTT requires certificate and hostname verification")
        raw = socket.create_connection(
            (c["host"], c["port"]), timeout=CONNECT_TIMEOUT
        )
        sock = None
        try:
            sock = context.wrap_socket(raw, server_hostname=c["host"])
            sock.settimeout(10.0)
            self._send_raw_sock(
                sock,
                0x10,
                string("MQTT")
                + b"\x04\xc2\x00\x3c"
                + string(
                    "X:APP;A:4;V:2;"
                    + ("RES:" + c["resource"] + ";" if c.get("resource") else "")
                )
                + string(str(c["user_id"]))
                + string(c["password"]),
            )
            header, data = self._recv_frame_from(sock)
            if header != 0x20 or len(data) != 2:
                raise ConnectionError("Invalid MQTT connection acknowledgement")
            if data[1] in (4, 5):
                raise CloudAuthenticationError("MQTT authentication failed")
            if data != b"\x00\x00":
                raise ConnectionError("MQTT connection refused")

            with self._lock:
                self.socket = sock
                self._closed.clear()
            topics = [
                f"${kind}/{device_id}"
                for device_id in self.device_ids
                for kind in ("6", "8", "a", "x", "y")
            ]
            mid = self._alloc_mid()
            self._send_raw_sock(
                sock,
                0x82,
                struct.pack("!H", mid)
                + b"".join(string(t) + b"\x01" for t in topics),
            )
            while True:
                header, data = self._recv_frame_from(sock)
                if header >> 4 == 3:
                    # Rare but valid: a push can race ahead of SUBACK.
                    self._handle_frame(header, data)
                    continue
                if header == 0x90:
                    if (
                        len(data) != 2 + len(topics)
                        or data[:2] != struct.pack("!H", mid)
                        or any(v not in (0, 1) for v in data[2:])
                    ):
                        raise ConnectionError("MQTT subscription refused")
                    break
            sock.settimeout(None)
            reader = threading.Thread(
                target=self._reader_loop,
                args=(sock,),
                name="changhuxi-mqtt-reader",
                daemon=True,
            )
            reader.start()
        except Exception:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            else:
                raw.close()
            with self._lock:
                if self.socket is sock:
                    self.socket = None
            raise

    def _shutdown_socket(self):
        with self._lock:
            sock = self.socket
            self.socket = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._fail_pending(ConnectionError("MQTT connection closed"))
        self._connected.clear()
        self._closed.set()

    def _fail_connection(self, err=None):
        with self._lock:
            sock = self.socket
            self.socket = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        lost = ConnectionError("MQTT connection closed")
        lost.__cause__ = err
        self._fail_pending(lost)
        self._connected.clear()
        self._closed.set()

    def _fail_pending(self, err):
        with self._lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for item in pending:
            item.error = err
            item.event.set()

    # ---- raw MQTT ------------------------------------------------------
    @staticmethod
    def _build_packet(header, data):
        size = len(data)
        remaining = bytearray()
        while True:
            digit = size % 128
            size //= 128
            remaining.append(digit | (128 if size else 0))
            if not size:
                break
        return bytes([header]) + bytes(remaining) + data

    def _send_raw_sock(self, sock, header, data):
        sock.sendall(self._build_packet(header, data))

    def _send_frame(self, header, data):
        with self._send_lock:
            sock = self.socket
            if sock is None or self._closed.is_set():
                raise ConnectionError("MQTT is not connected")
            try:
                self._send_raw_sock(sock, header, data)
            except OSError as err:
                raise ConnectionError("MQTT send failed") from err

    @staticmethod
    def _recv_exact_from(sock, size):
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("MQTT connection closed")
            data += chunk
        return data

    def _recv_frame_from(self, sock):
        header = self._recv_exact_from(sock, 1)[0]
        size = 0
        for shift in range(0, 28, 7):
            digit = self._recv_exact_from(sock, 1)[0]
            size |= (digit & 127) << shift
            if not digit & 128:
                break
        else:
            raise ValueError("invalid MQTT remaining length")
        if size > 1048576:
            raise ValueError("oversized MQTT frame")
        return header, self._recv_exact_from(sock, size)

    def _alloc_mid(self):
        with self._lock:
            self._mid = self._mid % 65535 + 1
            return self._mid

    def _reader_loop(self, sock):
        err = None
        try:
            while not self._stop.is_set() and self.socket is sock:
                header, data = self._recv_frame_from(sock)
                self._handle_frame(header, data)
        except Exception as exc:
            err = exc
        finally:
            if self.socket is sock:
                _LOGGER.debug("Changhuxi MQTT reader ended: %s", type(err).__name__ if err else "closed")
                self._fail_connection(err)

    def _handle_frame(self, header, data):
        if header >> 4 != 3:
            return
        if len(data) < 2:
            raise ValueError("truncated MQTT topic length")
        topic_length = int.from_bytes(data[:2], "big")
        if not topic_length or len(data) < 2 + topic_length:
            raise ValueError("truncated MQTT topic")
        topic = data[2 : 2 + topic_length].decode()
        offset = 2 + topic_length
        qos = (header >> 1) & 3
        if qos == 1:
            if len(data) < offset + 2:
                raise ValueError("missing MQTT message identifier")
            packet_id = data[offset : offset + 2]
            offset += 2
            self._ack_publish(packet_id)
        elif qos:
            raise ValueError("unsupported MQTT QoS")
        payload = data[offset:]

        if topic.startswith("$6/"):
            device_id = topic[3:]
            if device_id not in self.device_ids:
                return
            if len(payload) < 5:
                raise ValueError("truncated datapoint push")
            kind, length = struct.unpack("!HH", payload[:4])
            if kind != 6 or length != len(payload) - 4 or payload[4] != 0x60:
                raise ValueError("invalid datapoint push")
            points = data_points(payload[5:])
            if self._push_log_count < 30:
                self._push_log_count += 1
                _LOGGER.warning("CHXDBG push %s %s", device_id, points)
            if points:
                self.points.setdefault(device_id, {}).update(points)
                if self.on_push is not None:
                    try:
                        self.on_push(device_id, points)
                    except Exception:
                        _LOGGER.exception("Changhuxi push callback failed")
            return

        if topic.startswith("$8/") or topic.startswith("$a/"):
            if len(payload) < 4:
                return
            packet_type, size = struct.unpack("!HH", payload[:4])
            if size != len(payload) - 4:
                raise ValueError("invalid Xlink TLV length")
            body = payload[4:]
            if len(body) < 3:
                return
            request_id = int.from_bytes(body[:2], "big")
            result = body[2]
            with self._lock:
                pending = self._pending.get(request_id)
            if (
                pending is None
                or pending.expected != packet_type
                or pending.device_id != topic[3:]
            ):
                return
            if result:
                pending.error = ControlRejectedError(
                    f"Xlink device rejected request: {result}"
                )
            else:
                pending.result = body[3:]
            pending.event.set()

    def _ack_publish(self, packet_id):
        try:
            self._send_frame(0x40, packet_id)
        except Exception:
            pass

    # ---- Xlink API -----------------------------------------------------
    def _wait_connected(self, timeout=10.0):
        if not self._connected.is_set():
            self._connected.wait(timeout)
        if not self._connected.is_set():
            raise ConnectionError("MQTT is not connected")

    def request(self, device_id, kind, payload, expected, timeout=12.0):
        device_id = str(device_id)
        self._wait_connected()
        request_id = self._alloc_mid()
        pending = _PendingRequest(expected, device_id)
        with self._lock:
            self._pending[request_id] = pending
        packet = tlv(kind, struct.pack("!H", request_id) + payload)
        body = (
            string(f"${kind:x}/{device_id}")
            + struct.pack("!H", request_id)
            + packet
        )
        try:
            self._send_frame(0x32, body)
            if not pending.event.wait(timeout):
                raise TimeoutError("Xlink response timed out")
            if pending.error is not None:
                raise pending.error
            return pending.result
        except OSError as err:
            self._fail_connection(err)
            raise ConnectionError("MQTT send failed") from err
        finally:
            with self._lock:
                self._pending.pop(request_id, None)

    def get(self, device_id):
        device_id = str(device_id)
        body = self.request(device_id, 9, b"\x80", 10)
        if not body:
            raise ValueError("missing datapoint flags")
        flag, body = body[0], body[1:]
        if flag & 128:
            if len(body) < 2:
                raise ValueError("missing Xlink device name length")
            length = int.from_bytes(body[:2], "big")
            if len(body) < 2 + length:
                raise ValueError("truncated Xlink device name")
            body = body[2 + length :]
        if not flag & 64:
            raise ValueError("response contains no datapoints")
        points = data_points(body)
        if points.get(31) not in (0, 1, 2):
            raise ValueError("response contains no valid purifier power state")
        self.points[device_id] = dict(points)
        return points

    def set(self, device_id, points):
        """Send once like the app; ACK accepts, $6 push confirms in realtime."""
        device_id = str(device_id)
        validate_control_points(points)
        cached = dict(self.points.get(device_id) or {})
        payload = b"".join(
            struct.pack("!BHI", index, 0xA004, value)
            for index, value in points.items()
        )
        try:
            self.request(device_id, 7, b"\x60" + payload, 8, timeout=6.0)
        except ControlRejectedError:
            self.last_control_confirmed[device_id] = False
            raise
        except (TimeoutError, ConnectionError, OSError, ValueError) as err:
            # The command may have reached the device even when the ACK was lost.
            # Ask once for the live datapoints; never resend the control.
            try:
                current = self.get(device_id)
            except Exception:
                current = None
            if current is not None and all(
                current.get(k) == v for k, v in points.items()
            ):
                self.last_control_confirmed[device_id] = True
                return current
            self.last_control_confirmed[device_id] = False
            raise TimeoutError(
                "Purifier did not acknowledge the control command"
            ) from err
        self.last_control_confirmed[device_id] = False
        merged = {**cached, **points}
        # Do NOT write this optimistic merge into self.points: only real $6
        # pushes / $a snapshots are authoritative for future no-op checks.
        return merged

def validate_control_points(points):
    """Allow only the reviewed device controls and values."""
    if not points or any(
        type(index) is not int
        or type(value) is not int
        or index not in (31, 32, 33, 35, 36, 37)
        or (index == 31 and value not in (0, 1))
        or (index == 32 and value not in (0, 1, 2, 3))
        or (index == 33 and value not in (0, 1))
        or (index == 35 and value not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 249))
        or (index == 36 and not 0 <= value <= 0xFFFF)
        or (index == 37 and not 1 <= value <= 6)
        for index, value in points.items()
    ):
        raise ValueError("Unsupported purifier control datapoint or value")

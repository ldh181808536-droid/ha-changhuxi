"""Serialize account operations and keep devices independently available."""

import asyncio
import hashlib
import logging
import random
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util.ssl import client_context

from .cloud import (
    CloudAuthenticationError,
    ControlRejectedError,
    PersistentClient,
)
from .const import (
    BUZZER_BIT,
    CONF_CREDENTIALS,
    CONF_RESOURCE,
    DOMAIN,
    FAST_POLL_DURATION_SECONDS,
    FAST_POLL_INTERVAL_SECONDS,
    IDLE_SCAN_RANGE_SECONDS,
    MODES,
)
from .model import decode
from .poll_guard import PollGuard, is_poll_blocked

_LOGGER = logging.getLogger(__name__)

_TRANSIENT_ERRORS = (OSError, ValueError, ConnectionError, TimeoutError)
# A single missed poll is a normal cloud hiccup. Only after this many consecutive
# failures (~90 s at the 30 s poll interval) is the purifier shown as unavailable.
MAX_CONSECUTIVE_FAILURES = 3
# 控制后先把目标状态立即画在卡片上（和 App 点下去立刻变一致），
# 等待设备 $6 推送确认；12 秒内相反读数视为迟到快照，不闪回。
EXPECTATION_TTL_SECONDS = 24.0
EXPECTATION_HOLD_SECONDS = 12.0
EXPECTATION_MISMATCHES = 2
# $6 是设备真实上报；$a 缓存偶发滞后/字段撕裂，短期内以真实推送为准。
PUSH_AUTHORITY_SECONDS = 180.0


def _percentage_for(power: bool | None, mode: str | None, gear: Any) -> int | None:
    if not power:
        return 0
    if mode == "turbo":
        return 100
    if mode == "sleep":
        return 17
    if mode == "manual" and isinstance(gear, int) and 1 <= gear <= 6:
        return round(gear * 100 / 6)
    return None


def _point_matches(value: dict[str, Any], point: int, wanted: int) -> bool:
    """Compare one raw datapoint against a decoded coordinator snapshot."""
    if point == 31:
        return value.get("power") == (wanted == 1)
    if point == 32:
        mode = next((k for k, v in MODES.items() if v == wanted), None)
        return value.get("preset_mode") == mode
    if point == 33:
        return value.get("child_lock") == (wanted == 1)
    if point == 35:
        return value.get("brightness") == wanted
    if point == 36:
        return value.get("switch_mask") == wanted
    if point == 37:
        return value.get("gear") == wanted
    return False


def _apply_expected_point(value: dict[str, Any], point: int, wanted: int) -> None:
    """Project one accepted raw datapoint into the decoded entity fields."""
    if point == 31:
        value["power"] = wanted == 1
        value["percentage"] = _percentage_for(
            value["power"], value.get("preset_mode"), value.get("gear")
        )
        return
    if point == 32:
        mode = next((k for k, v in MODES.items() if v == wanted), None)
        value["preset_mode"] = mode
        value["percentage"] = _percentage_for(
            value.get("power"), mode, value.get("gear")
        )
        return
    if point == 33:
        value["child_lock"] = wanted == 1
        return
    if point == 35:
        value["brightness"] = wanted
        return
    if point == 36:
        value["switch_mask"] = wanted
        value["buzzer"] = bool(wanted & BUZZER_BIT)
        return
    if point == 37:
        value["gear"] = wanted
        value["percentage"] = _percentage_for(
            value.get("power"), value.get("preset_mode"), wanted
        )


@dataclass
class _Expectation:
    """In-flight command: keep the accepted state on screen while it settles."""

    expiry: float
    hold_until: float
    points: dict[int, int]
    mismatches: dict[int, int]


def _random_interval() -> timedelta:
    """空闲 5~10 分钟随机，避免固定频率轮询云端。"""
    low, high = IDLE_SCAN_RANGE_SECONDS
    return timedelta(seconds=random.randint(low, high))


class ChanghuxiCoordinator(DataUpdateCoordinator[dict]):
    """Persistent MQTT session + realtime pushes, app-style optimistic control."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, devices: list[dict]):
        super().__init__(
            hass, _LOGGER, name=DOMAIN, config_entry=entry, update_interval=_random_interval()
        )
        self.entry = entry
        self.devices = devices
        self.lock = asyncio.Lock()
        self._control_lock = asyncio.Lock()
        self.failures: dict[str, int] = {}
        self._fast_until = 0.0
        self._expectations: dict[str, _Expectation] = {}
        self._poll_guard = PollGuard(
            hass, f"{DOMAIN}_{entry.entry_id}", "畅呼吸净化器"
        )
        self._loop = hass.loop
        self._client: PersistentClient | None = None
        self._client_lock = threading.Lock()
        self._raw: dict[str, dict[int, int]] = {}
        self._raw_primed: dict[str, bool] = {}
        self._raw_push_at: dict[str, dict[int, float]] = {}
        self._needs_resync: dict[str, bool] = {}
        self._client_was_connected = False

    # ---- connection ----------------------------------------------------
    def _base_config(self) -> dict:
        credentials = self.entry.data[CONF_CREDENTIALS]
        user_id = str(credentials["user_id"])
        return {
            "host": "smartisan-cm.xlink.cn",
            "port": 1884,
            "user_id": user_id,
            "password": hashlib.md5(
                (user_id + credentials["authorize"]).encode()
            ).hexdigest().upper(),
            "resource": self.entry.data[CONF_RESOURCE],
        }

    def _ensure_client(self) -> PersistentClient:
        with self._client_lock:
            if self._client is None:
                client = PersistentClient(
                    self._base_config(),
                    [str(d["id"]) for d in self.devices],
                    client_context(),
                    on_push=self._on_push_threadsafe,
                    on_state=self._on_connection_threadsafe,
                )
                self._client = client
                client.start()
            return self._client

    async def async_shutdown(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            await self.hass.async_add_executor_job(client.stop)

    def _on_push_threadsafe(self, device_id: str, points: dict[int, int]) -> None:
        try:
            self._loop.call_soon_threadsafe(self._handle_push, str(device_id), dict(points))
        except RuntimeError:
            pass

    def _on_connection_threadsafe(self, connected: bool) -> None:
        try:
            self._loop.call_soon_threadsafe(self._handle_connection_state, bool(connected))
        except RuntimeError:
            pass

    def _handle_connection_state(self, connected: bool) -> None:
        if connected:
            was = self._client_was_connected
            self._client_was_connected = True
            if not was and any(self._raw_primed.values()):
                _LOGGER.info("Changhuxi MQTT reconnected; resyncing device state")
                for device in self.devices:
                    self._needs_resync[str(device["id"])] = True
                self._schedule_fast_poll()
                self.hass.async_create_task(self.async_request_refresh())
        else:
            self._client_was_connected = False

    def _read_points(self, device_id):
        return self._ensure_client().get(device_id)

    def _control(self, device_id, points):
        client = self._ensure_client()
        result = client.set(device_id, points)
        return result, client.last_control_confirmed.get(device_id, False)

    # ---- snapshot/push merging ----------------------------------------
    def _merge_snapshot(
        self,
        device_id: str,
        fresh: dict[int, int],
        snapshot_started: float,
        resync: bool = False,
    ) -> dict[int, int]:
        cached = self._raw.setdefault(device_id, {})
        push_at = self._raw_push_at.setdefault(device_id, {})
        now = time.monotonic()
        if resync or not cached:
            if resync:
                keep = {
                    idx: val
                    for idx, val in cached.items()
                    if push_at.get(idx, 0.0) >= snapshot_started
                }
            else:
                keep = {}
            cached.clear()
            push_at.clear()
            cached.update(fresh)
            for idx, val in keep.items():
                cached[idx] = val
                push_at[idx] = now
            self._raw_primed[device_id] = True
            return dict(cached)

        for idx, val in fresh.items():
            ts = push_at.get(idx)
            if (
                ts is not None
                and now - ts < PUSH_AUTHORITY_SECONDS
                and cached.get(idx) != val
            ):
                # $6 push is authoritative; $a snapshot is lagging/torn.
                continue
            cached[idx] = val
        self._raw_primed[device_id] = True
        return dict(cached)

    def _handle_push(self, device_id: str, points: dict[int, int]) -> None:
        if device_id not in {str(d["id"]) for d in self.devices}:
            return
        now = time.monotonic()
        cached = self._raw.setdefault(device_id, {})
        cached.update(points)
        push_at = self._raw_push_at.setdefault(device_id, {})
        for idx in points:
            push_at[idx] = now
        if not self._raw_primed.get(device_id):
            return
        value = self._apply_expectation(device_id, decode(dict(cached)))
        self._finish_fast_poll_if_idle()
        new_value = {**value, "available": True}
        data = dict(self.data or {})
        if data.get(device_id) == new_value:
            return
        data[device_id] = new_value
        self.async_set_updated_data(data)

    # ---- coordinator ---------------------------------------------------
    async def _async_pause_poll(self, reason: Any) -> None:
        """拒绝/黑名单时停止自动轮询并推送告警。"""
        self._fast_until = 0.0
        self._expectations.clear()
        self.update_interval = None
        self._schedule_refresh()
        await self._poll_guard.async_pause(reason)

    async def async_manual_refresh(self) -> None:
        """手动刷新：恢复轮询后再拉取一次。"""
        self._fast_until = 0.0
        self._poll_guard.reset()
        self.update_interval = _random_interval()
        await self.async_refresh()

    async def _async_update_data(self):
        if time.monotonic() >= self._fast_until and not self._poll_guard.paused:
            self.update_interval = _random_interval()
        result = {}
        async with self.lock:
            for device in self.devices:
                device_id = str(device["id"])
                snapshot_started = time.monotonic()
                try:
                    fresh = await self.hass.async_add_executor_job(
                        self._read_points, device_id
                    )
                except CloudAuthenticationError as err:
                    await self._async_pause_poll(f"云账号认证失败: {err}")
                    raise ConfigEntryAuthFailed(
                        "Cloud authentication failed; sign in again"
                    ) from err
                except _TRANSIENT_ERRORS as err:
                    if is_poll_blocked(err):
                        await self._async_pause_poll(err)
                        raise UpdateFailed(f"畅呼吸轮询已暂停: {err}") from err
                    _LOGGER.debug("A purifier query failed: %s", type(err).__name__)
                    failures = self.failures.get(device_id, 0) + 1
                    self.failures[device_id] = failures
                    previous = (self.data or {}).get(device_id)
                    if (
                        previous
                        and previous.get("available")
                        and failures < MAX_CONSECUTIVE_FAILURES
                    ):
                        # Bridge the hiccup with the last known reading.
                        result[device_id] = previous
                    else:
                        result[device_id] = {"available": False}
                    continue
                self.failures[device_id] = 0
                resync = self._needs_resync.pop(device_id, False)
                raw = self._merge_snapshot(
                    device_id, fresh, snapshot_started, resync=resync
                )
                value = self._apply_expectation(device_id, decode(raw))
                result[device_id] = {**value, "available": True}
        if not self._expectations and time.monotonic() < self._fast_until and not self._poll_guard.paused:
            self._fast_until = 0.0
            self.update_interval = _random_interval()
        if not any(v.get("available") for v in result.values()) and not self.data:
            raise UpdateFailed("No selected purifier responded")
        if self._poll_guard.paused:
            self._poll_guard.reset()
        return result

    def _schedule_fast_poll(self) -> None:
        if not self._poll_guard.paused:
            self._fast_until = time.monotonic() + FAST_POLL_DURATION_SECONDS
            self.update_interval = timedelta(seconds=FAST_POLL_INTERVAL_SECONDS)
            # The update_interval setter does not reschedule an already armed
            # DataUpdateCoordinator timer; do it explicitly or fast poll never runs.
            self._schedule_refresh()

    def _finish_fast_poll_if_idle(self) -> None:
        if self._expectations or self._poll_guard.paused:
            return
        if time.monotonic() < self._fast_until:
            self._fast_until = 0.0
            self.update_interval = _random_interval()
            self._schedule_refresh()

    def _apply_expectation(
        self, device_id: str, value: dict[str, Any]
    ) -> dict[str, Any]:
        """Keep accepted state until a real $6 push/get confirms it."""
        now = time.monotonic()
        expectation = self._expectations.get(device_id)
        if expectation is None:
            return value
        if now >= expectation.expiry:
            self._expectations.pop(device_id, None)
            return value

        confirmed: list[int] = []
        released: list[int] = []
        for point, wanted in expectation.points.items():
            if _point_matches(value, point, wanted):
                expectation.mismatches[point] = 0
                confirmed.append(point)
                continue
            if now < expectation.hold_until:
                _apply_expected_point(value, point, wanted)
                continue
            expectation.mismatches[point] = expectation.mismatches.get(point, 0) + 1
            if expectation.mismatches[point] < EXPECTATION_MISMATCHES:
                _apply_expected_point(value, point, wanted)
                continue
            released.append(point)

        for point in confirmed:
            expectation.points.pop(point, None)
        for point in released:
            expectation.points.pop(point, None)
        if not expectation.points:
            self._expectations.pop(device_id, None)
        return value

    def _set_expectation(self, device_id: str, points: dict[int, int]) -> None:
        now = time.monotonic()
        self._expectations[device_id] = _Expectation(
            expiry=now + EXPECTATION_TTL_SECONDS,
            hold_until=now + EXPECTATION_HOLD_SECONDS,
            points=dict(points),
            mismatches={},
        )

    def _publish_optimistic(self, device_id: str, points: dict[int, int]) -> None:
        previous = (self.data or {}).get(device_id)
        if not previous or not previous.get("available"):
            return
        value = dict(previous)
        for point, wanted in points.items():
            _apply_expected_point(value, point, wanted)
        data = dict(self.data or {})
        data[device_id] = {**value, "available": True}
        self.async_set_updated_data(data)

    async def async_control(self, device_id: str, points: dict[int, int]):
        """App semantics: paint immediately, send once, reconcile via pushes."""
        device_id = str(device_id)
        self._set_expectation(device_id, points)
        self._schedule_fast_poll()
        self._publish_optimistic(device_id, points)
        # Do not wait behind a slow background poll: the persistent MQTT
        # session multiplexes requests, so send the command immediately.
        async with self._control_lock:
            try:
                _actual, confirmed = await self.hass.async_add_executor_job(
                    self._control, device_id, points
                )
            except CloudAuthenticationError as err:
                self._expectations.pop(device_id, None)
                await self._async_pause_poll(f"云账号认证失败: {err}")
                self.entry.async_start_reauth(self.hass)
                raise HomeAssistantError("Sign in to Changhuxi again") from err
            except ControlRejectedError as err:
                self._expectations.pop(device_id, None)
                self._schedule_fast_poll()
                try:
                    fresh = await self.hass.async_add_executor_job(
                        self._read_points, device_id
                    )
                except _TRANSIENT_ERRORS:
                    fresh = None
                if fresh is not None:
                    raw = self._merge_snapshot(device_id, fresh, time.monotonic())
                    actual = self._apply_expectation(device_id, decode(raw))
                    self.async_set_updated_data(
                        {**(self.data or {}), device_id: {**actual, "available": True}}
                    )
                raise HomeAssistantError(f"净化器拒绝了本次指令: {err}") from err
            except _TRANSIENT_ERRORS as err:
                if is_poll_blocked(f"{err} {getattr(err, '__cause__', '')}"):
                    self._expectations.pop(device_id, None)
                    await self._async_pause_poll(err)
                    raise HomeAssistantError(f"畅呼吸拒绝访问，已暂停自动轮询: {err}") from err
                _LOGGER.warning(
                    "Purifier %s control not acknowledged yet (%s); keeping optimistic state and waiting for push",
                    device_id,
                    type(err).__name__,
                )
                # 保持乐观目标，等 $6 推送或快轮询自然确认；不报错、不回滚旧值。
                return
            self.failures[device_id] = 0
            if not confirmed:
                _LOGGER.debug(
                    "Purifier %s accepted control; waiting for $6 push", device_id
                )

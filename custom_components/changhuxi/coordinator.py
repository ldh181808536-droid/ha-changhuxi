"""Serialize account operations and keep devices independently available."""

import asyncio
import hashlib
import logging
import random
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util.ssl import client_context

from .cloud import Client, CloudAuthenticationError, ControlRejectedError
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

_TRANSIENT_ERRORS = (OSError, ValueError, ConnectionError)
# A single missed poll is a normal cloud hiccup. Only after this many consecutive
# failures (~90 s at the 30 s poll interval) is the purifier shown as unavailable.
MAX_CONSECUTIVE_FAILURES = 3
# 设备机械切换/云端推送可能晚于 ACK。锁定窗口内，旧状态快照不能把卡片闪回。
EXPECTATION_TTL_SECONDS = 120.0
# 窗口前段（命令刚被受理）出现相反读数一律视为迟到快照；
# 超过这个时间后仍连续相反，才认为设备真的没执行，放开锁定。
EXPECTATION_HOLD_SECONDS = 15.0
EXPECTATION_MISMATCHES = 2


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
        if wanted == 0:
            value["percentage"] = 0
        return
    if point == 32:
        mode = next((k for k, v in MODES.items() if v == wanted), None)
        value["preset_mode"] = mode
        if mode == "turbo":
            value["percentage"] = 100
        elif mode == "sleep":
            value["percentage"] = 17
        elif mode == "manual":
            gear = value.get("gear")
            value["percentage"] = round(gear * 100 / 6) if gear in range(1, 7) else None
        elif mode == "auto":
            value["percentage"] = None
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
        if value.get("preset_mode") == "manual":
            value["percentage"] = round(wanted * 100 / 6)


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
    """Poll selected purifiers without blocking the HA event loop."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, devices: list[dict]):
        super().__init__(
            hass, _LOGGER, name=DOMAIN, config_entry=entry, update_interval=_random_interval()
        )
        self.entry = entry
        self.devices = devices
        self.lock = asyncio.Lock()
        self.failures: dict[str, int] = {}
        self._fast_until = 0.0
        # device_id -> _Expectation
        self._expectations: dict[str, _Expectation] = {}
        self._poll_guard = PollGuard(
            hass, f"{DOMAIN}_{entry.entry_id}", "畅呼吸净化器"
        )

    async def _async_pause_poll(self, reason: Any) -> None:
        """拒绝/黑名单时停止自动轮询并推送告警。"""
        self._fast_until = 0.0
        self._expectations.clear()
        self.update_interval = None
        await self._poll_guard.async_pause(reason)

    async def async_manual_refresh(self) -> None:
        """手动刷新：恢复轮询后再拉取一次。"""
        self._fast_until = 0.0
        self._poll_guard.reset()
        self.update_interval = _random_interval()
        await self.async_refresh()

    def _config(self, device_id):
        credentials = self.entry.data[CONF_CREDENTIALS]
        user_id = str(credentials["user_id"])
        return {
            "host": "smartisan-cm.xlink.cn",
            "port": 1884,
            "user_id": user_id,
            "password": hashlib.md5((user_id + credentials["authorize"]).encode())
            .hexdigest()
            .upper(),
            "resource": self.entry.data[CONF_RESOURCE],
            "device_id": int(device_id),
        }

    def _read_points(self, device_id):
        with Client(self._config(device_id), client_context()) as client:
            return client.get()

    def _control(self, device_id, points):
        with Client(self._config(device_id), client_context()) as client:
            result = client.set(points)
            return decode(result), client.last_control_confirmed

    def _read(self, device_id):
        return decode(self._read_points(device_id))

    async def _async_update_data(self):
        if time.monotonic() >= self._fast_until and not self._poll_guard.paused:
            self.update_interval = _random_interval()
        result = {}
        async with self.lock:
            for device in self.devices:
                device_id = str(device["id"])
                try:
                    value = await self.hass.async_add_executor_job(self._read, device_id)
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
                        # Bridge the hiccup with the last known reading instead of
                        # blanking every card on the dashboard.
                        result[device_id] = previous
                    else:
                        result[device_id] = {"available": False}
                    continue
                self.failures[device_id] = 0
                value = self._apply_expectation(device_id, dict(value))
                result[device_id] = {**value, "available": True}
        if not any(v.get("available") for v in result.values()) and not self.data:
            raise UpdateFailed("No selected purifier responded")
        if self._poll_guard.paused:
            self._poll_guard.reset()
        return result

    def _schedule_fast_poll(self) -> None:
        if not self._poll_guard.paused:
            self._fast_until = time.monotonic() + FAST_POLL_DURATION_SECONDS
            self.update_interval = timedelta(seconds=FAST_POLL_INTERVAL_SECONDS)

    def _apply_expectation(
        self, device_id: str, value: dict[str, Any]
    ) -> dict[str, Any]:
        """Prevent an in-flight command from being overwritten by stale state.

        旧实现只压 12 秒：设备机械动作慢一点，锁定一过期就先闪回旧状态、
        再跳到真实状态，卡片来回抖两次。现在改为：
        - 受理后 hold 窗口内的相反读数一律按迟到快照丢弃；
        - hold 之后仍连续相反，才认定设备确实没执行并放开该点；
        - 总锁定时长放宽，避免慢设备卡在窗口边缘抖。
        """
        now = time.monotonic()
        expectation = self._expectations.get(device_id)
        if expectation is None:
            return value

        if now >= expectation.expiry:
            self._expectations.pop(device_id, None)
            return value

        released: list[int] = []
        for point, wanted in expectation.points.items():
            if _point_matches(value, point, wanted):
                expectation.mismatches[point] = 0
                continue
            if now < expectation.hold_until:
                _apply_expected_point(value, point, wanted)
                continue
            expectation.mismatches[point] = expectation.mismatches.get(point, 0) + 1
            if expectation.mismatches[point] < EXPECTATION_MISMATCHES:
                _apply_expected_point(value, point, wanted)
                continue
            # 连续相反读数：认定为设备真实状态，不再掩盖
            released.append(point)

        for point in released:
            expectation.points.pop(point, None)
        # 所有期望点都已由真实读数确认/放弃后，解除锁定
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

    async def async_control(self, device_id: str, points: dict[int, int]):
        """Send once, follow app semantics, and fast-poll for reported state."""
        async with self.lock:
            try:
                actual, confirmed = await self.hass.async_add_executor_job(
                    self._control, device_id, points
                )
            except CloudAuthenticationError as err:
                await self._async_pause_poll(f"云账号认证失败: {err}")
                self.entry.async_start_reauth(self.hass)
                raise HomeAssistantError("Sign in to Changhuxi again") from err
            except ControlRejectedError as err:
                self._schedule_fast_poll()
                try:
                    actual = await self.hass.async_add_executor_job(self._read, device_id)
                except _TRANSIENT_ERRORS:
                    actual = None
                if actual is not None:
                    self.failures[device_id] = 0
                    actual = self._apply_expectation(device_id, dict(actual))
                    self.async_set_updated_data(
                        {**(self.data or {}), device_id: {**actual, "available": True}}
                    )
                raise HomeAssistantError(f"净化器拒绝了本次指令: {err}") from err
            except _TRANSIENT_ERRORS as err:
                if is_poll_blocked(f"{err} {getattr(err, '__cause__', '')}"):
                    await self._async_pause_poll(err)
                    raise HomeAssistantError(f"畅呼吸拒绝访问，已暂停自动轮询: {err}") from err
                _LOGGER.warning(
                    "Purifier %s did not confirm a control command (%s); holding optimistic state and fast-polling",
                    device_id,
                    type(err).__name__,
                )
                # 指令可能只是回执/推送到得慢：先保留目标状态进入快轮，避免卡片瞬间闪回。
                # 若设备确实没执行，hold 窗口结束且连续多轮仍相反后会自然回落到真实状态。
                self._schedule_fast_poll()
                self._set_expectation(device_id, points)
                try:
                    actual = await self.hass.async_add_executor_job(self._read, device_id)
                except _TRANSIENT_ERRORS:
                    previous = (self.data or {}).get(device_id) or {}
                    actual = dict(previous)
                self.failures[device_id] = 0
                actual = self._apply_expectation(device_id, dict(actual))
                self.async_set_updated_data(
                    {**(self.data or {}), device_id: {**actual, "available": True}}
                )
                return
            self.failures[device_id] = 0
            # 所有控制路径（包括仅收到 $8 ACK、尚未收到目标推送的情况）都进入
            # 2 秒快轮，由真实读数在随后几秒内收敛或回弹。
            self._schedule_fast_poll()
            self._set_expectation(device_id, points)
            if not confirmed:
                _LOGGER.info(
                    "Purifier %s accepted control before datapoints converged; fast polling",
                    device_id,
                )
            actual = self._apply_expectation(device_id, dict(actual))
            self.async_set_updated_data(
                {**(self.data or {}), device_id: {**actual, "available": True}}
            )

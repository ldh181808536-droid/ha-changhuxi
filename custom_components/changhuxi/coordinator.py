"""Serialize account operations and keep devices independently available."""

import asyncio
import hashlib
import logging
import random
import time
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util.ssl import client_context

from .cloud import Client, CloudAuthenticationError, ControlRejectedError
from .const import (
    CONF_CREDENTIALS,
    CONF_RESOURCE,
    DOMAIN,
    FAST_POLL_DURATION_SECONDS,
    FAST_POLL_INTERVAL_SECONDS,
    IDLE_SCAN_RANGE_SECONDS,
)
from .model import decode
from .poll_guard import PollGuard, is_poll_blocked

_LOGGER = logging.getLogger(__name__)

_TRANSIENT_ERRORS = (OSError, ValueError, ConnectionError)
# A single missed poll is a normal cloud hiccup. Only after this many consecutive
# failures (~90 s at the 30 s poll interval) is the purifier shown as unavailable.
MAX_CONSECUTIVE_FAILURES = 3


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
        self._poll_guard = PollGuard(
            hass, f"{DOMAIN}_{entry.entry_id}", "畅呼吸净化器"
        )

    async def _async_pause_poll(self, reason: Any) -> None:
        """拒绝/黑名单时停止自动轮询并推送告警。"""
        self._fast_until = 0.0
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
                    self.async_set_updated_data(
                        {**(self.data or {}), device_id: {**actual, "available": True}}
                    )
                raise HomeAssistantError(f"净化器拒绝了本次指令: {err}") from err
            except _TRANSIENT_ERRORS as err:
                if is_poll_blocked(f"{err} {getattr(err, '__cause__', '')}"):
                    await self._async_pause_poll(err)
                    raise HomeAssistantError(f"畅呼吸拒绝访问，已暂停自动轮询: {err}") from err
                _LOGGER.warning(
                    "Purifier %s did not confirm a control command (%s); re-reading state",
                    device_id,
                    type(err).__name__,
                )
                # Never mark the entities unavailable because a confirmation was lost:
                # fast-poll and re-read the purifier, publish what it actually reports.
                self._schedule_fast_poll()
                try:
                    actual = await self.hass.async_add_executor_job(self._read, device_id)
                except _TRANSIENT_ERRORS as verify_err:
                    raise HomeAssistantError(
                        "净化器未确认本次指令，且暂时读不到当前状态；卡片保留上一次读数，请稍后确认是否生效"
                    ) from verify_err
                self.failures[device_id] = 0
                self.async_set_updated_data(
                    {**(self.data or {}), device_id: {**actual, "available": True}}
                )
                raise HomeAssistantError(
                    "净化器未确认本次指令，已重新读取实际状态，请查看后再决定是否重试"
                ) from err
            self.failures[device_id] = 0
            # 所有控制路径（包括仅收到 $8 ACK、尚未收到目标推送的情况）都进入
            # 2 秒快轮，由真实读数在随后几秒内收敛或回弹。
            self._schedule_fast_poll()
            if not confirmed:
                _LOGGER.info(
                    "Purifier %s accepted control before datapoints converged; fast polling",
                    device_id,
                )
            self.async_set_updated_data(
                {**(self.data or {}), device_id: {**actual, "available": True}}
            )

"""Manual refresh button for Changhuxi purifiers."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity

from .entity import ChanghuxiEntity


async def async_setup_entry(hass, entry, async_add_entities):
    coordinator = entry.runtime_data
    async_add_entities(
        ChanghuxiRefreshButton(coordinator, device) for device in coordinator.devices
    )


class ChanghuxiRefreshButton(ChanghuxiEntity, ButtonEntity):
    """Trigger an immediate cloud query for this purifier."""

    _attr_name = "立即刷新"
    _attr_icon = "mdi:refresh"

    def __init__(self, coordinator, device):
        super().__init__(coordinator, device, "manual_refresh")

    async def async_press(self) -> None:
        await self.coordinator.async_manual_refresh()

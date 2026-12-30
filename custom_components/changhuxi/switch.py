"""Purifier child lock."""

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory

from .const import BUZZER_BIT
from .entity import ChanghuxiEntity


async def async_setup_entry(hass, entry, async_add_entities):
    c = entry.runtime_data
    async_add_entities(
        [ChanghuxiChildLock(c, d) for d in c.devices]
        + [ChanghuxiBuzzer(c, d) for d in c.devices]
    )


class ChanghuxiChildLock(ChanghuxiEntity, SwitchEntity):
    _attr_translation_key = "child_lock"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, device):
        super().__init__(coordinator, device, "child_lock")

    @property
    def is_on(self):
        return self.value.get("child_lock")

    async def async_turn_on(self, **kwargs):
        await self.coordinator.async_control(self.device_id, {33: 1})

    async def async_turn_off(self, **kwargs):
        await self.coordinator.async_control(self.device_id, {33: 0})


class ChanghuxiBuzzer(ChanghuxiEntity, SwitchEntity):
    _attr_translation_key = "buzzer"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:volume-high"

    def __init__(self, coordinator, device):
        super().__init__(coordinator, device, "buzzer")

    @property
    def is_on(self):
        return self.value.get("buzzer")

    def _current_mask(self):
        mask = self.value.get("switch_mask")
        if mask is None:
            raise ValueError("Purifier did not report the switch mask")
        return mask

    async def _write_bit(self, enabled: bool):
        mask = self._current_mask()
        new_mask = (mask | BUZZER_BIT) if enabled else (mask & ~BUZZER_BIT)
        await self.coordinator.async_control(self.device_id, {36: new_mask})

    async def async_turn_on(self, **kwargs):
        await self._write_bit(True)

    async def async_turn_off(self, **kwargs):
        await self._write_bit(False)

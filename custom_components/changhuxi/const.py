"""Constants for the unofficial Changhuxi integration."""

from homeassistant.const import Platform

DOMAIN = "changhuxi"
PLATFORMS = [Platform.BUTTON, Platform.FAN, Platform.SENSOR, Platform.SWITCH, Platform.SELECT]
IDLE_SCAN_RANGE_SECONDS = (300, 600)  # 5~10 分钟随机
FAST_POLL_INTERVAL_SECONDS = 2
FAST_POLL_DURATION_SECONDS = 20
PRODUCT_A3XX = "160fa6b1b95b03e9160fa6b1b95b2401"
MODES = {"auto": 0, "manual": 1, "turbo": 2, "sleep": 3}
BRIGHTNESS = {"auto": 0, "off": 249, **{f"level_{i}": i for i in range(1, 9)}}
BUZZER_BIT = 1 << 0
SWITCH_MASK_VALID_MAX = 0xFFFF
CONF_DEVICES = "devices"
CONF_SELECTED = "selected_devices"
CONF_CREDENTIALS = "credentials"
CONF_RESOURCE = "resource"

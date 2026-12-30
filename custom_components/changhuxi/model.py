"""Purifier datapoint decoding and validation, based on the Android model."""

import math

from .const import BUZZER_BIT, MODES, SWITCH_MASK_VALID_MAX

SENTINELS = {1073741824, -2147483648, -1073741824}
FILTER_TIMING_MAX = 1840000
FILTER_CCM_MIN = 2340000
FILTER_CCM_MAX = 55840321
FILTER_RESURRECT_MIN = 1870001
FILTER_RESURRECT_MAX = 1900001
FILTER_SENTINELS = {0xE0000000, 0x80000000, -536870912, -2147483648}


def decode_filter(value):
    """Decode a filter life datapoint into (percent, life type, raw value)."""
    if value is None or value in FILTER_SENTINELS:
        return None, None, value
    if isinstance(value, bool) or not isinstance(value, int):
        return None, None, value
    if 0 <= value <= FILTER_TIMING_MAX:
        return round(value / FILTER_TIMING_MAX * 100, 1), "timing", value
    if FILTER_CCM_MIN <= value <= FILTER_CCM_MAX:
        return (
            round(
                (value - FILTER_CCM_MIN)
                / (FILTER_CCM_MAX - FILTER_CCM_MIN)
                * 100,
                1,
            ),
            "ccm",
            value,
        )
    if FILTER_RESURRECT_MIN <= value <= FILTER_RESURRECT_MAX:
        return 100.0, "resurrect", value
    return None, None, value


def decode(points: dict[int, int]) -> dict:
    """Never translate sensor sentinel values into apparently clean air."""
    power = points.get(31)
    mode = points.get(32)
    gear = points.get(37)
    pm = points.get(3)
    temperature = points.get(13)
    humidity = points.get(14)
    rpm = points.get(2)
    switch_mask = points.get(36)
    if not isinstance(switch_mask, int) or not 0 <= switch_mask <= SWITCH_MASK_VALID_MAX:
        switch_mask = None
    top_percent, top_type, top_raw = decode_filter(points.get(38))
    bottom_percent, bottom_type, bottom_raw = decode_filter(points.get(39))
    return {
        "power": power == 1 if power in (0, 1, 2) else None,
        "preset_mode": next((k for k, v in MODES.items() if v == mode), None),
        "percentage": 0
        if power == 0
        else (
            100
            if mode == 2
            else 17
            if mode == 3
            else round(gear * 100 / 6)
            if mode == 1 and gear in range(1, 7)
            else None
        ),
        "gear": gear,
        "pm25": pm if pm is not None and 0 <= pm < 10000 else None,
        "temperature": round(((temperature & 65535) - 27315) / 100, 2)
        if temperature is not None and temperature not in SENTINELS | {55365}
        else None,
        "humidity": (humidity & 65535) / 100
        if humidity is not None
        and humidity not in SENTINELS | {28050}
        and 0 <= (humidity & 65535) <= 10000
        else None,
        "rpm": rpm if rpm is not None and 0 <= rpm < 100000 else None,
        "child_lock": points.get(33) == 1 if points.get(33) in (0, 1) else None,
        "brightness": points.get(35),
        "switch_mask": switch_mask,
        "buzzer": bool(switch_mask & BUZZER_BIT) if switch_mask is not None else None,
        "error_code": points.get(5),
        "filter_top_remaining": top_percent,
        "filter_top_type": top_type,
        "filter_top_raw": top_raw,
        "filter_bottom_remaining": bottom_percent,
        "filter_bottom_type": bottom_type,
        "filter_bottom_raw": bottom_raw,
    }


def speed_points(percentage: int) -> dict[int, int]:
    """Map percentages onto the hardware's six discrete manual gears."""
    if (
        isinstance(percentage, bool)
        or not isinstance(percentage, (int, float))
        or not math.isfinite(percentage)
        or not 0 <= percentage <= 100
    ):
        raise ValueError("Percentage must be between 0 and 100")
    return (
        {31: 0} if percentage == 0 else {31: 1, 32: 1, 37: max(1, math.ceil(percentage * 6 / 100))}
    )

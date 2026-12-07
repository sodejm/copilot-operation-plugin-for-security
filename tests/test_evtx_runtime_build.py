"""The retired laboratory wheel builder is absent from the checkout."""

from pathlib import Path


def test_retired_hexdump_wheel_builder_is_not_shipped():
    root = Path(__file__).resolve().parents[1]
    assert not (root / "laboratories/service-runtime/build_hexdump_wheel.py").exists()

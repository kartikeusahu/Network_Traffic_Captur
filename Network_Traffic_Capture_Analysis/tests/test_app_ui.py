"""
test_app_ui.py
End-to-end Streamlit AppTest verification for app.py.
"""

from pathlib import Path
from streamlit.testing.v1 import AppTest


APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_app_initial_load_and_tabs():
    at = AppTest.from_file(APP_PATH, default_timeout=20)
    at.run()

    assert not at.exception, f"Unexpected app exception: {at.exception}"
    assert not at.error, f"Unexpected app error: {at.error}"
    assert len(at.tabs) == 4
    assert len(at.dataframe) >= 4


def test_app_sidebar_filters_and_pcapng_switch():
    at = AppTest.from_file(APP_PATH, default_timeout=20)
    at.run()

    # Click the .pcapng sample button in the sidebar
    pcapng_buttons = [btn for btn in at.sidebar.button if "pcapng" in btn.label.lower()]
    assert pcapng_buttons, "Lab Sample (.pcapng) button not found"
    pcapng_buttons[0].click().run()
    assert not at.exception

    # Filter by DNS protocol in sidebar multiselect
    assert len(at.sidebar.multiselect) >= 1
    at.sidebar.multiselect[0].select("DNS").run()
    assert not at.exception

    # Filter by non-existent IP to ensure empty-filter warning renders cleanly
    src_inputs = [ti for ti in at.sidebar.text_input if "Source IP" in ti.label]
    assert src_inputs
    src_inputs[0].set_value("198.51.100.254").run()
    assert not at.exception
    assert len(at.warning) >= 1

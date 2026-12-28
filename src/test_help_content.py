from gui_state import GUI_PRESETS, GUI_SETTINGS_DEFAULTS
from help_content import TOPICS, PRESET_DESCRIPTIONS, preset_preview, search_topics, topic_text


def test_preset_descriptions_cover_builtin_presets():
    assert set(PRESET_DESCRIPTIONS) == {"Custom", *GUI_PRESETS}


def test_contextual_help_selection():
    assert "Smart ZIP (mixed)" in topic_text("Compression", "Smart ZIP (mixed)")
    assert "Current selection: ZIP" in topic_text("Archive Format", "ZIP")
    assert "Current selection" not in topic_text("Password", "secret-password")
    assert "secret-password" not in topic_text("Password", "secret-password")


def test_offline_search_matches_keywords():
    assert "Storage Benchmark" in search_topics("synthetic scratch")
    assert "Delete Source" in search_topics("destructive")
    assert set(search_topics("")) == set(TOPICS)
    assert not search_topics("zzzznomatch")


def test_preview_does_not_change_settings_or_show_password():
    settings = dict(GUI_SETTINGS_DEFAULTS, password="secret", source_dir="private-source")
    before = dict(settings)
    text = preset_preview(settings, "Large Evidence ZIP (Store)")
    assert "Store (0)" in text
    assert "Delete source" in text
    assert "secret" not in text
    assert "private-source" not in text
    assert settings == before
    assert "No processing settings will change" in preset_preview(settings, "Custom")


def test_no_hash_help_explains_reduced_verification():
    text = topic_text("Member Verification")
    assert "Clearing every hash checkbox disables" in text
    assert "volume SHA-256 checksums are still produced" in text

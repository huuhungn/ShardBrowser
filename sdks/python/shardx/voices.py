"""The speech voices of a desktop profile. The list is that of `src-tauri/src/speech.rs`,
whose tests compare them."""

from __future__ import annotations

from .profile import config_claims_mobile

# Chrome's network voices, the same on every desktop.
NETWORK_VOICES = (
    ("Google Deutsch", "de-DE"),
    ("Google US English", "en-US"),
    ("Google UK English Female", "en-GB"),
    ("Google UK English Male", "en-GB"),
    ("Google español", "es-ES"),
    ("Google español de Estados Unidos", "es-US"),
    ("Google français", "fr-FR"),
    ("Google हिन्दी", "hi-IN"),
    ("Google Bahasa Indonesia", "id-ID"),
    ("Google italiano", "it-IT"),
    ("Google 日本語", "ja-JP"),
    ("Google 한국의", "ko-KR"),
    ("Google Nederlands", "nl-NL"),
    ("Google polski", "pl-PL"),
    ("Google português do Brasil", "pt-BR"),
    ("Google русский", "ru-RU"),
    ("Google 普通话（中国大陆）", "zh-CN"),
    ("Google 粤語（香港）", "zh-HK"),
    ("Google 國語（臺灣）", "zh-TW"),
)


def settle_voices(config: dict) -> None:
    """Add the network voices a desktop profile lacks:
    the engine shows pages this computer's own voices for a desktop profile without a
    list, and can for a Windows one with a short list. The voices Windows itself has
    come from the engine, by language, whatever the list says; a phone has Android's.
    Mutates `config` in place."""
    if config_claims_mobile(config):
        return
    speech = config.get("speech")
    voices = speech.get("voices") if isinstance(speech, dict) else None
    # An entry the engine cannot use is no voice.
    voices = [
        v for v in (voices if isinstance(voices, list) else [])
        if isinstance(v, dict) and isinstance(v.get("name"), str) and isinstance(v.get("lang"), str)
    ]
    names = {v["name"] for v in voices}
    config["speech"] = {
        "voices": voices + [
            {"name": name, "lang": lang, "local_service": False, "is_default": False}
            for name, lang in NETWORK_VOICES if name not in names
        ]
    }

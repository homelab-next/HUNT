"""Quote text as a TOML basic string. JSON's string form is almost one, but it leaves U+007F raw and TOML forbids
that, and it lets half of a character (a lone surrogate) through."""

import json


def quote(value):
    """A text, or a list of texts, as TOML writes it. A lone surrogate raises ValueError."""
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(quote(item) for item in value) + "]"
    text = json.dumps(value, ensure_ascii=False)
    if any("\ud800" <= char <= "\udfff" for char in text):
        raise ValueError("a text holds half of a character, which TOML cannot hold")
    return text.replace("\x7f", "\\u007F")

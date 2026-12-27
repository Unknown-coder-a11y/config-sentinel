from configsentinel.sanitize import TRUNCATION_MARK, safe_text


def test_plain_text_is_unchanged():
    assert safe_text("nginx is active") == "nginx is active"


def test_tabs_and_newlines_are_kept():
    assert safe_text("a\tb\nc") == "a\tb\nc"


def test_colour_codes_are_stripped():
    assert safe_text("\x1b[31mred\x1b[0m") == "red"


def test_osc_title_sequences_are_stripped():
    assert safe_text("ok\x1b]0;pwned\x07done") == "okdone"
    assert safe_text("ok\x1b]0;pwned\x1b\\done") == "okdone"


def test_cursor_movement_and_screen_clear_are_stripped():
    assert safe_text("\x1b[2J\x1b[Hhello") == "hello"


def test_carriage_return_cannot_overwrite_a_line():
    assert "\r" not in safe_text("safe line\rEVIL OVERWRITE")


def test_bare_escape_and_other_controls_are_removed():
    cleaned = safe_text("a\x1b\x00\x07\x08b\x7f\x9bc")
    assert cleaned == "abc"


def test_bidi_overrides_are_removed():
    assert safe_text("file\u202egnp.exe") == "filegnp.exe"


def test_length_is_capped():
    out = safe_text("x" * 5000, limit=100)
    assert out == "x" * 100 + TRUNCATION_MARK


def test_non_strings_are_accepted():
    assert safe_text(None) == "None"
    assert safe_text(123) == "123"
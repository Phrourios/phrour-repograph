

def test_case_insensitive_fallback_keeps_the_original_case(tmp_path, monkeypatch):
    """On Windows normcase lowercases; the graph keys must keep their real case."""
    import os

    from phrour_repograph.paths import relative_path

    monkeypatch.setattr(os.path, "normcase", str.lower)
    assert str(relative_path("ROOT/SRC/File.py", "root")) == os.path.join("SRC", "File.py")

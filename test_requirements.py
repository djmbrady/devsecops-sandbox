import pathlib

def test_requirements_file():
    content = pathlib.Path("requirements.txt").read_text()
    assert "groq" in content
    assert "python-dotenv" in content
    assert "# CVE-2026-14456" in content

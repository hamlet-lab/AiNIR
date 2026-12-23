"""Build the PyPI page from README.md; everything else is in pyproject.toml.

README.md uses links relative to the repository. GitHub resolves them, PyPI
does not, so images and links would be broken there. The long description gets
absolute addresses instead.
"""

from pathlib import Path
import re

from setuptools import setup

REPOSITORY = "hamlet-lab/AiNIR"
IMAGES = f"https://raw.githubusercontent.com/{REPOSITORY}/main/"
PAGES = f"https://github.com/{REPOSITORY}/blob/main/"
RELATIVE = r"(?!https?://|#|mailto:)"


def pypi_description(readme: str) -> str:
    parts = re.split(r"(^```.*?^```)", readme, flags=re.M | re.S)
    for index in range(0, len(parts), 2):  # odd parts are code blocks
        text = re.sub(rf'(src|srcset)="{RELATIVE}', rf'\1="{IMAGES}', parts[index])
        parts[index] = re.sub(rf"\]\({RELATIVE}", f"]({PAGES}", text)
    return "".join(parts)


if __name__ == "__main__":
    setup(
        long_description=pypi_description((Path(__file__).parent / "README.md").read_text(encoding="utf-8")),
        long_description_content_type="text/markdown",
    )

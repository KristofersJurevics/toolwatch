"""Load an operator config. allow_private in the file is ignored."""
import json
from pathlib import Path


def load_config(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        raise ValueError("config must be an object with a targets array")
    if any(not isinstance(item, dict) for item in data["targets"]):
        raise ValueError("each target must be an object")
    return data

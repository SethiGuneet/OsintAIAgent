import json
from datetime import datetime, timezone


class Logger:

    def __init__(self, file_path="osint_log.json"):
        self.file_path = file_path

    def log(self, entry: dict):

        entry["timestamp"] = datetime.now(timezone.utc).isoformat()

        with open(self.file_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def safe_json(self,data):
        return json.loads(
            json.dumps(
                data,
                default=str
            )
        )
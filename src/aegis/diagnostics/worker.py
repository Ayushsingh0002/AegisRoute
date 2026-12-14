import json
import sys

from aegis.diagnostics.transport import https_probe


def main():
    try:
        result = https_probe(**json.load(sys.stdin))
    except Exception as error:
        result = {"status": "warning", "detail": "probe failed (" + type(error).__name__ + ")",
                  "actual_outbound": "unknown"}
    print(json.dumps(result))


if __name__ == "__main__":
    main()


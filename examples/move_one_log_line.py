"""Compare two invented output snapshots through the actual inspect-output CLI."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
CONTEXT = ROOT / "examples" / "selected-output" / "context.stdout"
LOG = b"[debug] summary ready\n"


def inspect(stdout, stderr):
    result = subprocess.run(
        [sys.executable, "-B", "-m", "hook_signal_gate", "inspect-output",
         "--stdout", str(stdout), "--stderr", str(stderr),
         "--event", "PostToolUse", "--mode", "sync", "--exit-code", "0",
         "--sanitized", "--complete", "--expect", "model_context"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    return json.loads(result.stdout)


def main():
    message = CONTEXT.read_bytes()
    print("Both snapshots say exit 0. Can one debug line change the route?")
    print("log on  | stdout/stderr bytes | output     | modeled route  | delivery")
    with TemporaryDirectory() as tmp:
        stdout, stderr = Path(tmp) / "stdout", Path(tmp) / "stderr"
        for stream, out, err in (
            ("stdout", LOG + message, b""),
            ("stderr", message, LOG),
        ):
            stdout.write_bytes(out)
            stderr.write_bytes(err)
            report = inspect(stdout, stderr)
            counts = report["streams"]
            sizes = f"{counts['stdout']['bytes']}/{counts['stderr']['bytes']}"
            routes = ", ".join(r["destination"] for r in report["modeled_routes"])
            if not routes:
                routes = "unknown" if report["status"] == "unknown" else "none"
            print(f"{stream:7} | {sizes:19} | {report['output_shape']:10} | "
                  f"{routes:14} | {report['actual_delivery']}")
    print("Only the debug line moved. A modeled route is not a delivery receipt.")


if __name__ == "__main__":
    main()

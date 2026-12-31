"""Original inert diagnostic worker. Only fixed text, bounded bytes and sleep."""
import sys
import time


def main():
    if len(sys.argv) != 2:
        return 64
    case = sys.argv[1]
    out, err = sys.stdout.buffer, sys.stderr.buffer
    if case == "stderr-exit0":
        err.write(b"local fixture: stderr warning with exit zero\n")
        err.flush()
    elif case == "structured-context":
        out.write(b'{"hookSpecificOutput":{"additionalContext":"local synthetic context A","hookEventName":"PostToolUse"}}\n')
        out.flush()
    elif case == "user-warning":
        out.write(b'{"systemMessage":"local synthetic user warning"}\n')
        out.flush()
    elif case == "exit2-feedback":
        out.write(b" \t\n")
        out.flush()
        err.write(b"local synthetic stderr feedback\n")
        err.flush()
        return 2
    elif case == "timeout":
        err.write(b"local fixture: waiting for timeout\n")
        err.flush()
        time.sleep(5.0)
    elif case == "truncation":
        out.write(b"T" * 24576)
        out.flush()
        err.write(b"local fixture: stderr remains separate\n")
        err.flush()
    elif case == "invalid-json":
        out.write(b'{"hookSpecificOutput":\n')
        out.flush()
    else:
        return 64
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

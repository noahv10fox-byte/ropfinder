"""Allow `python -m ropfinder`."""

import sys

from .cli import main


def _entry() -> int:
    try:
        return main()
    except BrokenPipeError:
        # The consumer closed the pipe (e.g. `ropfinder ... | head`): stop quietly.
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(_entry())

"""Entry point for revenant-agent.exe: the agent itself, with no window."""
import sys

from revenant.__main__ import main

if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.argv.append("run")
    main()

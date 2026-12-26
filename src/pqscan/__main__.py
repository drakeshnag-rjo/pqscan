"""Allow `python -m pqscan` as well as the installed pqscan command."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

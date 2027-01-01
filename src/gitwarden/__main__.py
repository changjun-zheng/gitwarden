"""Allow running GitWarden via ``python -m gitwarden``."""

from gitwarden.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

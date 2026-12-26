"""Compatibility wrapper: `python main.py scan` is the same as `python -m configsentinel scan`."""
from configsentinel.cli import run

if __name__ == "__main__":
    run()
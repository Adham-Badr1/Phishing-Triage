"""Shared test helpers (importable without pytest)."""
import asyncio
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def run(coro):
    return asyncio.run(coro)


def analyze(name: str) -> dict:
    from services.pipeline import analyze_email
    return run(analyze_email(name, fixture_bytes(name)))

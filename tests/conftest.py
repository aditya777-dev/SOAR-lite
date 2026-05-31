"""Shared pytest fixtures."""
import pytest
from pathlib import Path

SAMPLE_DIR = Path(__file__).parent / "sample_logs"

@pytest.fixture
def sample_dir():
    return SAMPLE_DIR

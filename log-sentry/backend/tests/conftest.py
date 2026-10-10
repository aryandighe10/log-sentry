import os

os.environ["LOGSENTRY_DB"] = ""  # tests run purely in memory

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.repository import repo


@pytest.fixture(autouse=True)
def fresh_repo():
    """Every test starts from the pristine seed dataset."""
    repo.reset()
    yield


@pytest.fixture()
def client():
    return TestClient(app)

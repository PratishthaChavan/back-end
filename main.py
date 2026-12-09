# Entry point shim: lets `uvicorn main:app --reload` work from back-end/.
from app.main import app  # noqa: F401

import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from typing import Optional
from pathlib import Path
from dotenv import load_dotenv
import json
import tempfile
from typing import Any
import logging

# Load .env from project root
root_dir = Path(__file__).resolve().parent.parent.parent
env_path = root_dir / '.env'
if env_path.exists():
    load_dotenv(env_path)

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin")
INGEST_TOKEN = os.environ.get("INGEST_TOKEN", "")
# DEV bypass: set DISABLE_AUTH=1 or DISABLE_AUTH=true to skip bearer checks (local dev only)
DISABLE_AUTH = os.environ.get("DISABLE_AUTH", "").lower() in ("1", "true", "yes")
# Token store file (persistent) - default to backend/.token
backend_dir = Path(__file__).resolve().parent.parent
DEFAULT_TOKEN_FILE = backend_dir / ".token"
TOKEN_STORE_PATH = Path(os.environ.get("TOKEN_STORE_PATH", str(DEFAULT_TOKEN_FILE)))
# Token TTL (seconds). Set to 0 to disable expiry. Default 24h
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "86400"))

bearer_scheme = HTTPBearer(auto_error=False)

class TokenStore:
	def __init__(self, path: Path | str):
		self.path = Path(path)
		self._token: Optional[str] = None
		self._load()

	def _load(self) -> None:
		try:
			if self.path.exists():
				# token stored as plain text or json {"token": "..."}
				text = self.path.read_text().strip()
				if not text:
					self._token = None
					return
				try:
					data = json.loads(text)
					self._token = data.get("token")
					self._issued_at = data.get("issued_at")
				except Exception:
					# plain text fallback
					self._token = text
					self._issued_at = None
		except Exception:
			self._token = None
			self._issued_at = None

	def _save(self) -> None:
		try:
			payload: dict[str, Any] = {"token": self._token, "issued_at": self._issued_at} if self._token is not None else {"token": "", "issued_at": None}
			# atomic write
			fd, tmp = tempfile.mkstemp(dir=str(self.path.parent))
			try:
				with os.fdopen(fd, "w") as f:
					f.write(json.dumps(payload))
				os.replace(tmp, str(self.path))
				# ensure file permissions are restrictive (rw-------)
				try:
					os.chmod(self.path, 0o600)
				except Exception:
					pass
			finally:
				if os.path.exists(tmp):
					try:
						os.remove(tmp)
					except Exception:
						pass
		except Exception:
			pass

	def issue(self) -> str:
		self._token = secrets.token_hex(16)
		# store issued_at as integer epoch seconds
		try:
			self._issued_at = int(__import__("time").time())
		except Exception:
			self._issued_at = None
		self._save()
		return self._token

	def _is_expired(self) -> bool:
		try:
			if TOKEN_TTL_SECONDS <= 0:
				return False
			if self._issued_at is None:
				return False
			import time

			return (int(time.time()) - int(self._issued_at)) > int(TOKEN_TTL_SECONDS)
		except Exception:
			return False

	def verify(self, token: str) -> bool:
		if self._token is None:
			return False
		if token != self._token:
			return False
		if self._is_expired():
			return False
		return True

	def refresh(self, token: str) -> Optional[str]:
		"""
		Rotate the token if the provided token is currently valid (not expired).
		Returns the new token (string), or None if refresh failed/invalid.
		"""
		if not self.verify(token):
			return None
		# issue a new token and persist
		new = secrets.token_hex(16)
		self._token = new
		try:
			import time

			self._issued_at = int(time.time())
		except Exception:
			self._issued_at = None
		self._save()
		return new

	def clear(self) -> None:
		self._token = None
		self._save()

	def remaining_ttl(self) -> Optional[int]:
		"""Return remaining TTL seconds or None if no token/unknown."""
		try:
			if self._token is None or self._issued_at is None or TOKEN_TTL_SECONDS <= 0:
				return None
			import time

			rem = int(TOKEN_TTL_SECONDS) - (int(time.time()) - int(self._issued_at))
			return rem if rem >= 0 else 0
		except Exception:
			return None

tokens = TokenStore(TOKEN_STORE_PATH)


def require_auth(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
	# Short-circuit auth in development when explicitly disabled
	logger = logging.getLogger("uvicorn.access")
	if DISABLE_AUTH:
		logger.debug("Auth disabled (DISABLE_AUTH=True)")
		return True
	# Credentials must be provided and use the Bearer scheme
	if not credentials:
		logger.info("Authorization missing on request")
		raise HTTPException(status_code=401, detail="Unauthorized")
	if credentials.scheme.lower() != 'bearer':
		logger.info(f"Authorization present but scheme is not Bearer: {credentials.scheme}")
		raise HTTPException(status_code=401, detail="Unauthorized")
	# Verify token (do not log full token)
	token = credentials.credentials
	if not tokens.verify(token):
		masked = (token[:6] + '...') if token else None
		logger.info(f"Invalid or expired token (masked={masked})")
		raise HTTPException(status_code=401, detail="Invalid token")
	return True


def check_ingest(header_token: Optional[str]) -> None:
	if not INGEST_TOKEN:
		return
	if not header_token or header_token != INGEST_TOKEN:
		raise HTTPException(status_code=401, detail="Invalid ingest token")

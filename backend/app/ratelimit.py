import time
from typing import Dict
from fastapi import Request, HTTPException

# Simple fixed-window per-IP limiter
class RateLimiter:
	def __init__(self, max_per_minute: int = 120):
		self.max_per_minute = max_per_minute
		self._counters: Dict[str, Dict[str, int]] = {}

	def check(self, ip: str) -> None:
		now_min = int(time.time() // 60)
		bucket = self._counters.setdefault(ip, {"window": now_min, "count": 0})
		if bucket["window"] != now_min:
			bucket["window"] = now_min
			bucket["count"] = 0
		bucket["count"] += 1
		if bucket["count"] > self.max_per_minute:
			raise HTTPException(status_code=429, detail="Too Many Requests")

limiter = RateLimiter()

async def require_rate_limit(request: Request):
	client_ip = request.client.host if request.client else "unknown"
	limiter.check(client_ip)
	return True

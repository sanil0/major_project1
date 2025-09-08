"""
DDoS Guard SDK
Python SDK for easy integration with DDoS Guard protection service
"""

from .client import DDosGuard, DDosGuardResponse, DDosGuardConfig
from .exceptions import DDosGuardError, APIError, AuthenticationError, RateLimitError

__version__ = "1.0.0"
__all__ = [
    "DDosGuard",
    "DDosGuardResponse", 
    "DDosGuardConfig",
    "DDosGuardError",
    "APIError",
    "AuthenticationError",
    "RateLimitError"
]

"""
DDoS Guard SDK Exceptions
Custom exceptions for DDoS Guard SDK
"""


class DDosGuardError(Exception):
    """Base exception for DDoS Guard SDK"""
    pass


class APIError(DDosGuardError):
    """API request failed"""
    pass


class AuthenticationError(DDosGuardError):
    """Authentication failed - invalid API key"""
    pass


class RateLimitError(DDosGuardError):
    """Rate limit exceeded"""
    pass


class ConfigurationError(DDosGuardError):
    """Invalid configuration"""
    pass

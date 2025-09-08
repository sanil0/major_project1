# DDoS Guard Python SDK

[![PyPI version](https://badge.fury.io/py/ddos-guard-sdk.svg)](https://badge.fury.io/py/ddos-guard-sdk)
[![Python Support](https://img.shields.io/pypi/pyversions/ddos-guard-sdk.svg)](https://pypi.org/project/ddos-guard-sdk/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Python SDK for [DDoS Guard](https://ddosguard.com) - Enterprise DDoS protection service.

## Quick Start

### Installation

```bash
pip install ddos-guard-sdk
```

### Basic Usage

```python
from ddos_guard_sdk import DDosGuard

# Initialize client
guard = DDosGuard(api_key="dg_your_api_key_here")

# Check if an IP should be blocked
result = guard.check_request(client_ip="192.168.1.100")

if result.blocked:
    print(f"Request blocked: {result.reason}")
else:
    print("Request allowed")
```

## Framework Integrations

### Flask Integration

```python
from flask import Flask, request, abort
from ddos_guard_sdk import DDosGuard

app = Flask(__name__)
guard = DDosGuard(api_key="dg_your_api_key_here")

@app.before_request
def check_ddos():
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
    
    if guard.is_blocked(
        client_ip=client_ip,
        user_agent=request.headers.get('User-Agent'),
        path=request.path,
        method=request.method
    ):
        abort(403, description="Request blocked by DDoS protection")

@app.route('/')
def home():
    return "Hello, World!"

if __name__ == '__main__':
    app.run()
```

### Flask Helper (Even Easier)

```python
from flask import Flask
from ddos_guard_sdk import FlaskDDosGuard

app = Flask(__name__)

# Automatically protects all routes
ddos_guard = FlaskDDosGuard(app, api_key="dg_your_api_key_here")

@app.route('/')
def home():
    return "Protected by DDoS Guard!"
```

### Django Integration

Add to your Django middleware:

```python
# settings.py
MIDDLEWARE = [
    'ddos_guard_sdk.DjangoDDosGuardMiddleware',
    # ... your other middleware
]

DDOS_GUARD_API_KEY = "dg_your_api_key_here"
```

## Advanced Usage

### Custom Configuration

```python
from ddos_guard_sdk import DDosGuard, DDosGuardConfig

config = DDosGuardConfig(
    api_key="dg_your_api_key_here",
    base_url="https://api.ddosguard.com/v1",
    timeout=10,
    max_retries=3,
    retry_delay=1.0
)

guard = DDosGuard(config=config)
```

### Managing Protection Targets

```python
# Add a new target
target = guard.add_target(
    name="My Web App",
    domain="myapp.com",
    aws_config={
        "vpc_id": "vpc-12345",
        "instance_ids": ["i-abc123"],
        "region": "us-east-1"
    },
    protection_rules={
        "rate_limit": 100,
        "geo_block": ["CN", "RU"],
        "custom_rules": []
    }
)

# List all targets
targets = guard.list_targets()

# Get metrics
metrics = guard.get_metrics()
print(f"Requests today: {metrics['requests_today']}")
print(f"Attacks blocked: {metrics['attacks_blocked']}")
```

### Webhook Configuration

```python
# Configure webhook for attack notifications
guard.configure_webhook(
    webhook_url="https://myapp.com/ddos-webhook",
    events=["attack_detected", "attack_mitigated"]
)
```

## API Reference

### DDosGuard Class

#### `__init__(api_key: str = None, config: DDosGuardConfig = None)`

Initialize DDoS Guard client.

**Parameters:**
- `api_key` (str): Your DDoS Guard API key
- `config` (DDosGuardConfig): Optional configuration object

#### `check_request(client_ip: str, domain: str = None, user_agent: str = None, path: str = "/", method: str = "GET") -> DDosGuardResponse`

Check if a request should be blocked.

**Parameters:**
- `client_ip` (str): Client's IP address
- `domain` (str, optional): Target domain
- `user_agent` (str, optional): Client's user agent
- `path` (str, optional): Request path (default: "/")
- `method` (str, optional): HTTP method (default: "GET")

**Returns:** `DDosGuardResponse` object with blocking decision

#### `is_blocked(client_ip: str, **kwargs) -> bool`

Simple check if IP should be blocked.

**Returns:** `True` if request should be blocked, `False` otherwise

### DDosGuardResponse Class

Response object containing:
- `blocked` (bool): Whether request should be blocked
- `reason` (str): Reason for blocking (if blocked)
- `client_ip` (str): Client IP address
- `timestamp` (str): Response timestamp
- `response_time_ms` (float): API response time in milliseconds
- `rule_matched` (str): Which protection rule was triggered

## Error Handling

```python
from ddos_guard_sdk import DDosGuard, DDosGuardError, AuthenticationError

try:
    guard = DDosGuard(api_key="invalid_key")
    result = guard.check_request("192.168.1.1")
except AuthenticationError:
    print("Invalid API key")
except DDosGuardError as e:
    print(f"DDoS Guard error: {e}")
```

### Exception Types

- `DDosGuardError`: Base exception
- `APIError`: API request failed
- `AuthenticationError`: Invalid API key
- `RateLimitError`: Rate limit exceeded
- `ConfigurationError`: Invalid configuration

## Configuration

### Environment Variables

You can also configure the SDK using environment variables:

```bash
export DDOS_GUARD_API_KEY="dg_your_api_key_here"
export DDOS_GUARD_BASE_URL="https://api.ddosguard.com/v1"
```

```python
# Will automatically use environment variables
guard = DDosGuard()
```

### Configuration Options

- `api_key`: Your DDoS Guard API key (required)
- `base_url`: API base URL (default: "https://api.ddosguard.com/v1")
- `timeout`: Request timeout in seconds (default: 10)
- `max_retries`: Maximum retry attempts (default: 3)
- `retry_delay`: Delay between retries in seconds (default: 1.0)

## Rate Limiting

The SDK automatically handles rate limiting with exponential backoff. If you exceed your plan's rate limits, the SDK will retry requests automatically.

## Fail-Safe Behavior

By default, if the DDoS Guard API is unavailable, the SDK will "fail open" (allow requests) to ensure your application remains available. You can customize this behavior:

```python
def custom_check_request(client_ip):
    try:
        return guard.check_request(client_ip)
    except DDosGuardError:
        # Fail closed - block requests if API is unavailable
        return DDosGuardResponse(blocked=True, reason="API unavailable")
```

## Getting Started

1. Sign up at [DDoS Guard](https://ddosguard.com)
2. Get your API key from the dashboard
3. Install the SDK: `pip install ddos-guard-sdk`
4. Add protection to your app (see examples above)

## Support

- 📖 [Documentation](https://docs.ddosguard.com)
- 🐛 [Bug Reports](https://github.com/ddosguard/python-sdk/issues)
- 💬 [Support](mailto:support@ddosguard.com)
- 🌐 [Website](https://ddosguard.com)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

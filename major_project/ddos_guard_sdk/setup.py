"""
Setup script for DDoS Guard SDK
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="ddos-guard-sdk",
    version="1.0.0",
    author="DDoS Guard Team",
    author_email="support@ddosguard.com",
    description="Python SDK for DDoS Guard protection service",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/ddosguard/python-sdk",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
    python_requires=">=3.7",
    install_requires=[
        "requests>=2.25.0",
    ],
    extras_require={
        "flask": ["Flask>=1.0.0"],
        "django": ["Django>=2.0.0"],
        "dev": [
            "pytest>=6.0",
            "pytest-cov",
            "black",
            "flake8",
            "mypy",
        ],
    },
    keywords="ddos protection security api sdk flask django",
    project_urls={
        "Bug Reports": "https://github.com/ddosguard/python-sdk/issues",
        "Documentation": "https://docs.ddosguard.com/sdk/python",
        "Source": "https://github.com/ddosguard/python-sdk",
        "Homepage": "https://ddosguard.com",
    },
)

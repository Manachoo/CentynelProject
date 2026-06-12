"""Vulnerable Express-like app for E2E testing.

Contains intentional cross-file vulnerabilities:
1. SQL injection: user input flows from controller → service → DB query
2. Missing auth middleware: admin endpoint without authentication check
"""

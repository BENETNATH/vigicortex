"""Bornes anti-abus relâchées pour la suite de tests (une seule IP TestClient
partagée par tous les tests — les bornes prod (10/h, 20/15min) y seraient
atteintes dès le 3e test). Les valeurs réelles vivent dans enroll.py."""
import os

os.environ.setdefault("WATCHTOWER_RATE_ENROLL_MAX", "10000")
os.environ.setdefault("WATCHTOWER_RATE_AUTHFAIL_MAX", "10000")

"""Bornes anti-abus relâchées pour la suite de tests (une seule IP TestClient
partagée par tous les tests — les bornes prod (10/h, 20/15min) y seraient
atteintes dès le 3e test). Les valeurs réelles vivent dans enroll.py.

Audit CRITIQUE-1 : les routes admin exigent le header X-VigiCortex-Admin
(secret) ET une origine loopback. Le TestClient passe de « testclient » :
la couche loopback est donc désactivée ICI (jamais en prod) et un secret
de test est défini — les tests le portent dans les headers (ADMIN)."""
import os

os.environ.setdefault("VIGICORTEX_RATE_ENROLL_MAX", "10000")
os.environ.setdefault("VIGICORTEX_RATE_AUTHFAIL_MAX", "10000")
os.environ.setdefault("VIGICORTEX_RATE_POLL_MAX", "10000")
os.environ.setdefault("VIGICORTEX_ADMIN_SECRET", "test-admin-secret")
os.environ.setdefault("VIGICORTEX_ADMIN_LOOPBACK_ONLY", "0")
# V3 / D-S4 (spec 2026-11-23) : gate IP courante désactivée dans la suite
# unitaire — le TestClient passe de « testclient » et ne résout rien. Les
# tests qui couvrent la gate la réactivent eux-mêmes (monkeypatch).
os.environ.setdefault("VIGICORTEX_TARGET_IP_GATING", "0")

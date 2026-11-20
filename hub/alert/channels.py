"""Chaine de livraison des alertes — le REPLI (D30).

L'email (mail.py) est la voie primaire, appelée par les notifeurs. Quand il
échoue, cette chaine prend le relais, dans l'ordre :
  1. ntfy (ntfy.py) — SI NTFY_TOPIC est configuré ;
  2. Matrix (matrix.py) — SI configuré.

Le premier repli qui réussit gagne. Tous down → exception : le caller
garde l'item en pending (retry au run suivant, cap 24 h) — jamais de perte
silencieuse.
"""
from __future__ import annotations


def fallback_post(text: str, subject: str = "Watchtower") -> None:
    """Repli ntfy → Matrix. Lève si tous les canaux de repli sont down."""
    try:
        from ntfy import configured, post as ntfy_post
        if configured():
            try:
                ntfy_post(text, subject)
                return
            except Exception as e:
                print(f"[warn] ntfy (repli) : {e}")
    except ImportError:
        pass
    from matrix import post as matrix_post
    matrix_post(text, subject)

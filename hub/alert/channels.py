"""Canaux de livraison des alertes — D30, puis D33 (parallèle).

D33 (2026-11-20) : l'email et ntfy sont envoyés EN PARALLÈLE à chaque
livraison, plus en succession — un serveur mail peut ACCEPTER (250 OK)
puis perdre le message SANS BOUNCE : dans ce cas une chaine de repli ne
se déclenche jamais, car l'envoi « réussit ». Les deux canaux partent
donc toujours ensemble (ntfy seulement si NTFY_TOPIC est configuré).

Si les deux échouent, Matrix (matrix.py, D21) est le dernier recours.
Tous down → la liste renvoyée est vide : le caller garde l'item en
pending (retry au run suivant, cap 24 h) — jamais de perte silencieuse.
"""
from __future__ import annotations


def ntfy_post(text: str, subject: str = "VigiCortex") -> None:
    """Canal ntfy (ntfy.py). Lève si NTFY_TOPIC non configuré ou down."""
    from ntfy import configured, post
    if not configured():
        raise ValueError("NTFY_TOPIC indéfini — canal ntfy inactif")
    post(text, subject)


def matrix_post(text: str, subject: str = "VigiCortex") -> None:
    """Canal Matrix (dernier recours, D21). Lève si non configuré ou down."""
    from matrix import post
    post(text, subject)


def deliver_parallel(email_fn, text: str, subject: str = "VigiCortex",
                     ntfy_fn=None, last_resort_fn=None) -> list:
    """D33 — email + ntfy EN PARALLÈLE (les deux partent toujours), puis
    dernier recours si les deux lèvent. Renvoie la liste des canaux
    RÉUSSI ("smtp", "ntfy", "matrix") — liste vide si tous les canaux
    sont down (le caller garde l'item pending).

    Les fonctions de canal lèvent en cas d'échec ; chaque canal est
    essayé indépendamment : le succès de l'un ne dispense pas l'autre —
    c'est le point du parallèle (le serveur mail peut accepter sans
    livrer, sans bounce).
    """
    if ntfy_fn is None:
        try:
            import ntfy as _ntfy
            ntfy_fn = _ntfy.post if _ntfy.configured() else None
        except ImportError:
            ntfy_fn = None
    if last_resort_fn is None:
        last_resort_fn = matrix_post

    # Audit MOYEN-13c : « parallèle » au sens FORT — les deux canaux sont
    # soumis au pool (max_workers=2) AVANT d'attendre le premier : le temps
    # total est le max des deux, pas leur somme (l'ancienne écriture
    # attendait l'email avant de lancer ntfy — une succession déguisée).
    via = []
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as ex:
        futures: dict = {}
        submit_errors: dict = {}
        try:
            futures["smtp"] = ex.submit(email_fn, text, subject)
        except Exception as e:  # noqa: BLE001 — canal non appelable
            submit_errors["smtp"] = e
        if ntfy_fn is not None:
            try:
                futures["ntfy"] = ex.submit(ntfy_fn, text, subject)
            except Exception as e:  # noqa: BLE001
                submit_errors["ntfy"] = e
        for name, e in submit_errors.items():
            print(f"[warn] channels : {name} : {e}")
        # L'ordre du résultat est l'ordre d'insertion ("smtp", "ntfy"),
        # indépendant de l'ordre de complétion.
        for name, fut in futures.items():
            try:
                fut.result()
            except Exception as e:  # noqa: BLE001 — chaque canal est indépendant
                print(f"[warn] channels : {name} : {e}")
            else:
                via.append(name)
    if not via:
        try:
            last_resort_fn(text, subject)
            via.append("matrix")
        except Exception as e:
            print(f"[warn] channels : matrix (dernier recours) : {e}")
    return via

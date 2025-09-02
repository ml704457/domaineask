# modules/secteur.py
import os
import sys
import json
import argparse
from datetime import datetime, timezone, timedelta
import typing as t
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import pandas as pd
import tldextract

BRAND_ALERT_URL = "https://brand-alert.whoisxmlapi.com/api/v2"
WHOIS_URL = "https://www.whoisxmlapi.com/whoisserver/WhoisService"

class BrandAlertError(Exception):
    pass

def _yesterday_utc_date() -> str:
    return (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()

def _normalize_domain(d: str) -> str | None:
    ext = tldextract.extract(str(d))
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return None

def _extract_domains(json_resp: dict) -> list[str]:
    candidates: list[str] = []
    if isinstance(json_resp, dict):
        if isinstance(json_resp.get("domains"), list):
            candidates = [str(x) for x in json_resp["domains"]]
        elif isinstance(json_resp.get("result"), dict):
            dl = json_resp["result"].get("domainsList", [])
            for item in dl:
                if isinstance(item, str):
                    candidates.append(item)
                elif isinstance(item, dict) and "domainName" in item:
                    candidates.append(str(item["domainName"]))
        elif isinstance(json_resp.get("domainsList"), list):
            for item in json_resp["domainsList"]:
                if isinstance(item, str):
                    candidates.append(item)
                elif isinstance(item, dict) and "domainName" in item:
                    candidates.append(str(item["domainName"]))

    out = set()
    for d in candidates:
        nd = _normalize_domain(d)
        if nd:
            out.add(nd)
    return sorted(out)

def _post_brand_alert(
    api_key: str,
    term: str,
    *,
    mode: str,
    with_typos: bool,
    since_date: str | None,
    timeout_s: int = 60,
) -> dict:
    if not api_key:
        raise BrandAlertError("WHOISXMLAPI_KEY manquant dans l'environnement.")

    payload = {
        "apiKey": api_key,
        "includeSearchTerms": [term],  # un seul mot-clé, tel quel
        "mode": mode,                   # 'purchase' pour obtenir la liste
        "withTypos": bool(with_typos),
        "responseFormat": "json",
    }
    if since_date:
        payload["sinceDate"] = since_date  # YYYY-MM-DD

    headers = {
        "User-Agent": "secteur.py/1.1",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    resp = requests.post(BRAND_ALERT_URL, headers=headers, json=payload, timeout=timeout_s)
    if resp.status_code >= 400:
        try:
            err = resp.json()
        except Exception:
            err = resp.text
        raise BrandAlertError(f"{resp.status_code} {resp.reason} - {err}")

    try:
        return resp.json()
    except json.JSONDecodeError as e:
        raise BrandAlertError(f"Réponse non-JSON: {resp.text[:300]}") from e

def fetch_domains_for_keyword(
    keyword: str,
    api_key: str,
    *,
    with_typos: bool,
    mode: str,
    since_date: str | None,
) -> list[str]:
    data = _post_brand_alert(
        api_key=api_key,
        term=keyword,
        mode=mode,
        with_typos=with_typos,
        since_date=since_date,
    )
    return _extract_domains(data)

# ---------- WHOIS enrichment ----------

def _extract_org_from_whois(json_resp: dict) -> str | None:
    """
    Essaie d'extraire un nom d'organisation pertinent du WHOIS.
    Ordre de préférence :
    - WhoisRecord.registrant.organization
    - WhoisRecord.registrant.name
    - WhoisRecord.registryData.registrant.organization
    - WhoisRecord.registryData.registrant.name
    """
    try:
        wr = json_resp.get("WhoisRecord") or {}
        reg = wr.get("registrant") or {}
        org = (reg.get("organization") or reg.get("name"))
        if org and isinstance(org, str) and org.strip():
            return org.strip()

        rd = wr.get("registryData") or {}
        reg2 = rd.get("registrant") or {}
        org2 = (reg2.get("organization") or reg2.get("name"))
        if org2 and isinstance(org2, str) and org2.strip():
            return org2.strip()
    except Exception:
        pass
    return None

def whois_lookup_org(domain: str, api_key: str, timeout_s: int = 40, prefer_fresh: bool = True) -> str | None:
    """
    Interroge WhoisXML WHOIS API pour un domaine et retourne le meilleur champ organisation trouvé.
    Docs: https://www.whoisxmlapi.com/whois-api-doc.php
    """
    params = {
        "apiKey": api_key,
        "domainName": domain,
        "outputFormat": "JSON",
    }
    if prefer_fresh:
        params["preferFresh"] = "1"

    headers = {"User-Agent": "secteur.py/1.1", "Accept": "application/json"}
    try:
        r = requests.get(WHOIS_URL, params=params, headers=headers, timeout=timeout_s)
        if r.status_code >= 400:
            # On ne bloque pas toute la pipeline sur un WHOIS en erreur
            return None
        data = r.json()
    except Exception:
        return None

    # Parfois "dataError": "MISSING_WHOIS_DATA" si privé/inconnu
    org = _extract_org_from_whois(data)
    if org:
        # Normalisation simple
        return " ".join(org.split())
    return None

def enrich_with_whois(domains: list[str], api_key: str, max_workers: int = 6, delay_between: float = 0.0) -> dict[str, t.Optional[str]]:
    """
    Retourne un dict { domaine: organisation_ou_None }
    Exécute les WHOIS en parallèle, avec un petit délai optionnel entre soumissions.
    """
    results: dict[str, t.Optional[str]] = {}
    if not domains:
        return results

    def _task(d: str) -> tuple[str, t.Optional[str]]:
        org = whois_lookup_org(d, api_key)
        return (d, org)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = []
        for d in domains:
            futures.append(ex.submit(_task, d))
            if delay_between > 0:
                time.sleep(delay_between)

        for f in as_completed(futures):
            try:
                d, org = f.result()
                results[d] = org
            except Exception:
                # On met None en cas d'erreur
                pass

    return results

# ---------- CLI ----------

def run_cli():
    parser = argparse.ArgumentParser(
        description="Liste des noms de domaine contenant un mot-clé (Brand-Alert) + enrichissement WHOIS (organisation)."
    )
    parser.add_argument("keyword", help="Mot-clé (français) tel quel, ex: 'abricot', 'finance', 'tétard'")
    parser.add_argument("output_csv", help="Chemin du CSV de sortie")
    parser.add_argument("--with-typos", action="store_true", help="Inclure les variantes typographiques (typosquatting)")
    parser.add_argument("--preview", action="store_true", help="Mode aperçu (ne renvoie pas la liste, donc pas de CSV utile)")
    parser.add_argument("--since", help="YYYY-MM-DD (défaut: hier en UTC)", default="")
    parser.add_argument("--whois", action="store_true", help="Activer l'enrichissement WHOIS (colonne organisation)")
    parser.add_argument("--whois-workers", type=int, default=6, help="Nombre de requêtes WHOIS en parallèle (par défaut 6)")
    parser.add_argument("--whois-delay", type=float, default=0.0, help="Délai entre soumissions (s) pour adoucir le rate-limit")
    args = parser.parse_args()

    api_key = os.getenv("WHOISXMLAPI_KEY", "").strip()
    if not api_key:
        print("Erreur: WHOISXMLAPI_KEY non défini dans l'environnement.", file=sys.stderr)
        sys.exit(2)

    mode = "preview" if args.preview else "purchase"
    since_date = args.since.strip() or _yesterday_utc_date()

    print(f"[i] Mot-clé: {args.keyword} | mode={mode} | withTypos={args.with_typos} | sinceDate={since_date} | WHOIS={args.whois}")

    # On génère le CSV quoi qu'il arrive (même vide)
    columns = ["mot_cle", "domaine", "organisation"]
    out_df = pd.DataFrame(columns=columns)

    try:
        domains = fetch_domains_for_keyword(
            keyword=args.keyword,
            api_key=api_key,
            with_typos=args.with_typos,
            mode=mode,
            since_date=since_date,
        )
    except BrandAlertError as e:
        out_df.to_csv(args.output_csv, index=False, encoding="utf-8")
        print(f"[-] Erreur Brand-Alert: {e}", file=sys.stderr)
        print(f"[✓] Export vide: {args.output_csv} (0 domaines)")
        sys.exit(1)

    org_map: dict[str, t.Optional[str]] = {d: None for d in domains}
    if args.whois and domains:
        print(f"[i] Enrichissement WHOIS pour {len(domains)} domaines ...")
        org_map = enrich_with_whois(domains, api_key, max_workers=args.whois_workers, delay_between=args.whois_delay)

    # Construction du DataFrame
    rows = []
    for d in domains:
        rows.append({
            "mot_cle": args.keyword,
            "domaine": d,
            "organisation": org_map.get(d) or "",
        })
    out_df = pd.DataFrame(rows, columns=columns)

    # Tri par organisation puis domaine pour “regrouper” visuellement
    out_df.sort_values(by=["organisation", "domaine"], inplace=True, kind="stable")
    out_df.to_csv(args.output_csv, index=False, encoding="utf-8")
    print(f"[✓] Export: {args.output_csv} ({len(domains)} domaines)")
    if args.whois:
        org_known = sum(1 for v in org_map.values() if v)
        print(f"[i] Organisations trouvées pour {org_known}/{len(domains)} domaines")

if __name__ == "__main__":
    run_cli()

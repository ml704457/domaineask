import dns.resolver
import pandas as pd

def analyze_spf(domain):
    result = {
        "domaine": domain,
        "nb_ipv4": 0,
        "nb_dns_requete": 0,
        "nb_requete_vide": 0
    }
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        spf_records = [str(r).strip('"') for r in answers if str(r).startswith('"v=spf1')]
        if spf_records:
            spf = spf_records[0]
            # Compter les include, a, mx, ip4...
            result["nb_ipv4"] = spf.count("ip4:")
            result["nb_dns_requete"] = spf.count("include:") + spf.count("a") + spf.count("mx")
            result["nb_requete_vide"] = spf.count("ptr")  # à adapter pour NXDOMAIN
    except Exception as e:
        result["error"] = str(e)
    return result

def run(input_file, output_file):
    with open(input_file) as f:
        domaines = [l.strip() for l in f if l.strip()]
    results = [analyze_spf(d) for d in domaines]
    pd.DataFrame(results).to_csv(output_file, index=False)

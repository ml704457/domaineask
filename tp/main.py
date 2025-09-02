import argparse
from modules import secteur, portefeuille, spf, dmarc, bimi, lookalike

def main():
    parser = argparse.ArgumentParser(description="Analyse DNS et domaine")
    parser.add_argument("action", choices=["secteur", "portefeuille", "spf", "dmarc", "bimi", "lookalike"])
    parser.add_argument("input", help="Fichier ou entrée à analyser")
    parser.add_argument("-o", "--output", default="result.csv", help="Fichier CSV de sortie")
    args = parser.parse_args()

    if args.action == "secteur":
        secteur.run(args.input, args.output)
    elif args.action == "portefeuille":
        portefeuille.run(args.input, args.output)
    elif args.action == "spf":
        spf.run(args.input, args.output)
    elif args.action == "dmarc":
        dmarc.run(args.input, args.output)
    elif args.action == "bimi":
        bimi.run(args.input, args.output)
    elif args.action == "lookalike":
        lookalike.run(args.input, args.output)

if __name__ == "__main__":
    main()

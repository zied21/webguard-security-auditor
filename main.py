import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from auditor import audit_site
from html_report import write_report
from models import SiteAudit


def positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("la valeur doit être positive")
    return number


def positive_int(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 20:
        raise argparse.ArgumentTypeError("le nombre de travailleurs doit être compris entre 1 et 20")
    return number


def read_sites(arguments: argparse.Namespace, parser: argparse.ArgumentParser) -> list[str]:
    sites = list(arguments.urls)
    if arguments.file:
        try:
            sites.extend(
                line.strip() for line in Path(arguments.file).read_text(encoding="utf-8-sig").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        except OSError as error:
            parser.error(f"impossible de lire le fichier: {error}")
    if not sites:
        parser.error("fournissez au moins une URL ou un fichier avec --file")
    return sites


def main() -> None:
    parser = argparse.ArgumentParser(description="Auditeur non intrusif de configuration HTTP/HTTPS.")
    parser.add_argument("urls", nargs="*", help="URL(s) autorisée(s) à auditer; sans schéma, HTTPS est utilisé")
    parser.add_argument("-f", "--file", help="fichier texte contenant une URL par ligne")
    parser.add_argument("-o", "--output", default="rapport_audit.html", help="chemin du rapport HTML")
    parser.add_argument("--timeout", type=positive_float, default=8.0, help="délai réseau en secondes (défaut: 8)")
    parser.add_argument("-w", "--workers", type=positive_int, default=5, help="audits simultanés (1 à 20, défaut: 5)")
    arguments = parser.parse_args()
    sites = read_sites(arguments, parser)

    with ThreadPoolExecutor(max_workers=arguments.workers) as executor:
        results: list[SiteAudit] = list(executor.map(lambda site: audit_site(site, arguments.timeout), sites))

    write_report(results, arguments.output)
    for result in results:
        score = f"{result.score:.1f}/100" if result.score is not None else "non calculée"
        status = f"HTTP {result.status_code}" if result.status_code is not None else result.error
        print(f"{result.initial_url}: {score} | {status}")
    print(f"Rapport HTML créé: {Path(arguments.output).resolve()}")


if __name__ == "__main__":
    main()
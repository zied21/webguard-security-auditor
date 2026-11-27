# WebGuard – Website Security Auditor

WebGuard est un tableau de bord Flask pour l’audit non intrusif de configuration HTTP/HTTPS. Il réutilise le moteur Python existant et conserve aussi la CLI. Les audits envoient uniquement des requêtes GET standard, suivent les redirections prévues par `requests` et valident normalement les certificats TLS et les noms d’hôte. Aucun payload ou mécanisme d’authentification n’est utilisé. Les valeurs des cookies ne sont ni stockées ni affichées.

Auditez uniquement des sites que vous êtes autorisé à tester. Le serveur de développement est lié par défaut à `127.0.0.1`.

## Installation sous Windows

Depuis la racine du projet, créez un environnement virtuel et installez les dépendances:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Lancez le tableau de bord:

```powershell
python -m web_app.app
```

Ouvrez `http://127.0.0.1:5000`. Le serveur écoute uniquement sur l’interface locale, le mode debug est désactivé. Les audits et rapports HTML sont conservés dans `instance/webguard/`.

### Archive MongoDB et rapports PDF

L’archive MongoDB utilise la base `audit_db` et la collection `reports`. Définissez `MONGODB_URI` avant de lancer Flask. La page Rapports n’affiche la connexion comme active qu’après un ping MongoDB réussi. En cas de panne, les rapports restent localement marqués « en attente » et peuvent être réessayés ou migrés après le rétablissement de la base. Les identifiants MongoDB ne sont jamais envoyés au navigateur.

```powershell
$env:MONGODB_URI = "mongodb://localhost:27017"
$env:WEBGUARD_ADMIN_TOKEN = "remplacer-par-un-secret-aleatoire-d-au-moins-32-caracteres"
python -m web_app.app
```

Pour MongoDB Atlas, utilisez la chaîne de connexion fournie par Atlas et gardez-la privée. `WEBGUARD_ADMIN_TOKEN` protège l’accès à l’archive, la migration et la suppression; choisissez un secret d’au moins 32 caractères. Authentifiez la session depuis la page Rapports. Les recherches acceptent une URL ou un identifiant d’audit; les résultats peuvent être filtrés par type et triés par date ou type. La suppression retire la copie MongoDB et conserve les fichiers locaux. Chaque rapport comparatif et individuel peut être consulté ou téléchargé en HTML ou en PDF.

Les rapports locaux existants sont importés depuis le bouton **Importer / réessayer les rapports locaux** après la connexion et l’authentification. Les identifiants de rapport sont déterministes pour rendre les réessais idempotents.

## Installation et lancement sous Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m web_app.app
```

Ouvrez `http://127.0.0.1:5000`.

## Tableau de bord

L’interface est conçue pour un écran de bureau d’au moins 1024 pixels CSS; elle conserve sa navigation latérale et ne bascule pas en mode mobile.

- **Vue d’ensemble**: nombre de sites audités, score moyen, seuil indicatif de robustesse à 80/100, historique et graphique comparatif.
- **Nouvel audit**: une ou plusieurs URL, ou fichier TXT UTF-8 d’une URL par ligne. Les lignes vides et commentaires `#` sont ignorés. Une analyse accepte au plus 30 sites et un fichier de 64 Ko.
- **Résultats**: score, code HTTP, redirections, en-têtes, recommandations, attributs de cookies, divulgations `Server`/`X-Powered-By` et détails du certificat TLS.
- **Rapports**: rapports comparatifs et individuels consultables ou téléchargeables au format HTML et PDF; archivage MongoDB dans `audit_db.reports`, migration des fichiers locaux, recherche/filtrage/tri et suppression protégée.

Les erreurs réseau sont isolées par site. Les données d’audit ne contiennent que les noms et attributs de cookies, jamais leurs valeurs. Les tâches sont exécutées avec un nombre limité de travailleurs.

## Interface en ligne de commande

La CLI d’origine reste disponible:

```powershell
python main.py https://example.org http://example.net
python main.py --file sites.txt --timeout 5 --workers 3 --output rapport.html
```

## Contrôles et barème

| Contrôle | Poids |
| --- | ---: |
| Redirection HTTP vers HTTPS (301/302) | 10 |
| HSTS avec `max-age` positif | 10 |
| CSP présente sans tokens permissifs repérés | 15 |
| `X-Content-Type-Options: nosniff` | 5 |
| `Referrer-Policy` reconnue et non `unsafe-url` | 5 |
| `X-Frame-Options` restrictif ou CSP `frame-ancestors` | 10 |
| Attributs Secure, HttpOnly et SameSite des cookies | 15 |
| Validation TLS du certificat et du nom d’hôte | 20 |
| TLS 1.2 ou 1.3 négocié | 10 |

Le score est la somme des points obtenus divisée par le poids des contrôles applicables. `N/A` est exclu du dénominateur; les cookies contribuent au prorata de leurs trois attributs. Les divulgations de versions serveur sont signalées avec des recommandations mais n’affectent pas le score. Les heuristiques CSP sont indicatives et ne remplacent pas une revue de politique.

## Tests

```powershell
python -m unittest -v
python main.py --help
```

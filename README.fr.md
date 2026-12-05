# certweaver

[![Tests](https://github.com/forgelab-me/certweaver/actions/workflows/tests.yml/badge.svg)](https://github.com/forgelab-me/certweaver/actions/workflows/tests.yml)
[![Docker](https://github.com/forgelab-me/certweaver/actions/workflows/docker.yml/badge.svg)](https://github.com/forgelab-me/certweaver/actions/workflows/docker.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

🇬🇧 [English](README.md) · 🇫🇷 Français

**Des certificats automatiques pour vos stacks Docker, émis par votre propre CA Microsoft et stockés dans Infisical.**

certweaver détermine les certificats dont vos stacks ont besoin, soit d'après les labels de vos
**conteneurs en cours d'exécution**, soit d'après les **fichiers compose de vos dépôts Git** (le certificat
peut donc exister avant le déploiement). Il réclame chacun à votre **Active Directory Certificate
Services** (via les pages de Web Enrollment), puis importe le certificat, sa clé privée et sa chaîne dans
**Infisical Cert Manager**. Il les renouvelle avant l'expiration. C'est l'équivalent de *cert-manager* pour
un homelab Docker avec une CA Windows.

```
 Labels Docker (conteneurs actifs) ──┐
                                     ├──► certweaver ──► AD CS Web Enrollment (/certsrv)
 Fichiers compose dans Git (avant    ┘         │
 le déploiement)                               └──────► Infisical Cert Manager (certificat + clé + chaîne)
```

Le reste de votre lab (reverse proxy, appliances, scripts) récupère ensuite le certificat dans Infisical,
en PEM ou en PFX, quand il en a besoin.

## Fonctionnalités

- Trois sources, utilisables ensemble ou seules :
  - **Un fichier de certificats que vous écrivez**, à la manière des objets Kubernetes (`kind: Certificate`) : la liste fait office de politique, relue dans Git, et certweaver n'a besoin ni d'accès à Docker ni de client Git. Voir [Fichier de certificats](docs/certificates-file.md) (en anglais).
  - **Labels Docker** des conteneurs actifs : `certweaver.enable`, `certweaver.cn`, `certweaver.san`, ou simplement une règle Traefik `Host(...)` pour les domaines listés dans `DOMAINS`.
  - **Fichiers compose dans Git** (clé de déploiement en lecture seule) : le certificat existe *avant* le déploiement, utile pour un conteneur qui a besoin de son certificat pour démarrer. Un certificat par nom, déduit des règles Traefik `Host(...)`. Voir [Source Git](docs/git-source.md) (en anglais).
- Fonctionne avec l'offre **gratuite d'Infisical** : le connecteur AD CS payant n'est pas nécessaire,
  certweaver fait l'enrôlement lui-même et utilise l'API d'*import de certificat*.
- Compatible **Windows Server 2025 / Extended Protection d'IIS** : client NTLMv2 intégré avec channel
  binding (pas besoin d'activer l'authentification `Basic`).
- Renouvelle avant expiration (`RENEW_BEFORE`, 30 jours par défaut) et réémet quand un nom voulu manque au certificat. **Pas de fichier d'état** : Cert Manager est la seule référence, chaque passage repart de ce qu'il contient ; le relancer deux fois ne change rien et perdre un volume ne coûte rien.
- Réagit aux événements Docker et interroge Git, avec une resynchronisation périodique ; temporisation après un échec.
- Sûr par conception : lit l'API Docker via un proxy en lecture seule (ou sans aucun accès Docker en mode
  Git), vérifie les clés d'hôte SSH, ne garde les clés privées qu'en mémoire (jamais sur disque), gère les secrets Docker
  (`*_FILE`), tourne en non-root dans une image distroless.
- Mode `-check` : teste l'authentification et la visibilité du template **sans rien émettre**.
- Mode `DRY_RUN` : liste ce qui serait émis.
- Image multi-architecture (`linux/amd64`, `linux/arm64`) sur `ghcr.io`.

## Démarrage rapide

1. **Préparer la CA et Infisical** (une fois) : [configuration AD CS](docs/setup-adcs.md) et
   [configuration Infisical](docs/setup-infisical.md) (en anglais).
2. Récupérer le fichier compose et le configurer :

   ```sh
   git clone https://github.com/forgelab-me/certweaver.git && cd certweaver
   cp .env.example .env              # à éditer : URLs, compte, template, ID d'application, et les deux secrets
   cp /chemin/vers/votre-ca-racine.crt ca.crt   # PEM, pour faire confiance à https://<ca>/certsrv
   echo "CA_CERT_FILE=./ca.crt" >> .env   # sinon compose monte le certificat factice
   # (examples/ca.example.crt est un certificat auto-signé factice qui montre le format PEM attendu)
   ```

   **Secrets.** `ADCS_PASSWORD` et `INFISICAL_CLIENT_SECRET` se renseignent au choix :
   - dans `.env` (simple, rien d'autre à faire), ou
   - dans des fichiers, selon la convention Docker `*_FILE` (recommandé, rien de sensible dans `.env`) :

     ```sh
     mkdir -p secrets
     printf '%s' 'mot-de-passe-du-compte-ca' > secrets/adcs_password
     printf '%s' 'secret-client-infisical' > secrets/infisical_client_secret
     # laissez ADCS_PASSWORD et INFISICAL_CLIENT_SECRET vides dans .env, puis ajoutez à chaque commande docker compose :
     #   -f compose.yaml -f compose.secrets.yaml
     ```

   Le fichier l'emporte toujours quand il existe. Si un `*_FILE` est défini mais que son fichier est absent
   et que la variable simple est renseignée, certweaver utilise la variable et journalise un avertissement.

3. **Tester la connexion à la CA** (n'émet rien) :

   ```sh
   docker compose run --rm certweaver -check -v
   ```

4. Démarrer, puis étiqueter un conteneur :

   ```sh
   docker compose up -d
   docker compose --profile example up -d whoami   # conteneur d'exemple, voir compose.yaml
   ```

   ```yaml
   services:
     monapp:
       image: monapp
       labels:
         certweaver.enable: "true"
         certweaver.cn: "monapp.example.lan"
         certweaver.san: "monapp.example.lan,monapp"
   ```

### Depuis un fichier que vous écrivez

Le moyen le plus direct d'avoir un certificat avant l'application : lister les certificats dans un fichier.

```yaml
apiVersion: certweaver/v1
kind: Certificate
metadata:
  name: blog
spec:
  commonName: blog.lab.local
  dnsNames: [www.blog.lab.local]
```

```sh
# .env
CERTIFICATES_PATH=/etc/certweaver/certificates.yaml   # montez le fichier à cet endroit
DOCKER_ENABLED=false                                     # rien d'autre à surveiller
```

Ni socket Docker, ni accès Git, ni clé SSH. Une stack complète est dans [examples/file-source](examples/file-source/) ;
le format est décrit dans [docs/certificates-file.md](docs/certificates-file.md) (en anglais).

### Depuis Git (avant que les conteneurs existent)

Pour obtenir les certificats avant le déploiement d'une stack, pointez certweaver vers les dépôts qui
contiennent vos fichiers compose. Les noms viennent des règles Traefik `Host(...)`, un certificat par nom :

```sh
# .env
GIT_REPOS=git@github.com:org/stacks.git
DOMAINS=lab.local                      # seuls les noms de ces domaines sont demandés
GIT_KNOWN_HOSTS_FILE=/etc/certweaver/known_hosts
DOCKER_ENABLED=false                       # facultatif : Git seul, sans socket ni proxy Docker
```

Plusieurs dépôts peuvent être listés (un par ligne ou séparés par des virgules, chacun avec ses `key=`, `branch=`, `path=`). La clé de déploiement SSH (lecture seule) va dans `secrets/git_deploy_key` (`GIT_SSH_KEY_FILE`). La
procédure complète (clé, `known_hosts`, compose, clés par dépôt) est dans
[docs/git-source.md](docs/git-source.md). Pour voir ce qui serait émis sans rien émettre :

```sh
docker compose run --rm -e DRY_RUN=true certweaver -once
```

### Zéro label : juste Traefik

Avec `DOMAINS=lab.local`, un conteneur (ou un service compose dans Git) qui a seulement une règle de routeur
reçoit son certificat sans aucun label certweaver :

```yaml
labels:
  traefik.http.routers.app.rule: Host(`app.lab.local`)   # certificat pour app.lab.local
```

Les noms hors `DOMAINS` (vos noms publics, gérés par exemple par Let's Encrypt) ne sont jamais demandés à
votre CA. Pour exclure un service : `certweaver.enable: "false"` ou `traefik.enable: "false"`.

## Labels

Ces labels fonctionnent sur les conteneurs actifs et dans les fichiers compose lus depuis Git (où
`certweaver.cn` et chaque entrée de `certweaver.san` donnent des certificats **séparés**, voir
[Source Git](docs/git-source.md)).

| Label | Obligatoire | Description |
|---|---|---|
| `certweaver.enable` | non | `true` force un certificat pour ce conteneur (quel que soit le domaine) ; `false` l'exclut. Sans lui, seuls les noms Traefik sous `DOMAINS` sont utilisés. |
| `certweaver.cn` | non | Common name, toujours ajouté aux SAN. **Facultatif si le conteneur a des règles Traefik `Host(...)`** : chaque hôte reçoit alors son propre certificat. Obligatoire sinon. |
| `certweaver.san` | non | SAN supplémentaires séparés par des virgules : noms DNS (jokers acceptés) et adresses IP. |
| `certweaver.template` | non | Template AD CS pour ce conteneur. Défaut : `ADCS_TEMPLATE`. |
| `certweaver.application` | non | Application Infisical Cert Manager (UUID). Défaut : `INFISICAL_APPLICATION_ID`. |
| `certweaver.key` | non | `rsa2048` (défaut), `rsa3072` ou `ecdsa-p256`. Vérifiez que le template l'autorise. |

Avec `certweaver.cn`, un certificat est géré par CN, avec le CN et les SAN. Sans lui (noms lus dans les règles
Traefik), chaque nom a son propre certificat. Modifier les SAN, le
template, l'application ou le type de clé déclenche une nouvelle émission. Avec Git, chaque nom a son
propre certificat.

## Configuration

Tout se règle par variables d'environnement. Les secrets (`ADCS_PASSWORD`, `INFISICAL_CLIENT_SECRET`, `GIT_SSH_KEY`) se donnent directement **ou** par fichier, selon la
convention des secrets Docker (`*_FILE`). Le fichier l'emporte quand il existe ; s'il est absent et que la variable
est renseignée, la variable est utilisée (avec un avertissement).

| Variable | Défaut | Description |
|---|---|---|
| `ADCS_URL` | – | URL du Web Enrollment, ex. `https://ca.example.lan/certsrv`. |
| `ADCS_USERNAME` | – | Compte de service, `DOMAINE\utilisateur`. |
| `ADCS_PASSWORD` / `ADCS_PASSWORD_FILE` | – | Son mot de passe (**secret**). |
| `ADCS_TEMPLATE` | – | Template par défaut, ex. `WebServer`. |
| `ADCS_CA_BUNDLE` | magasin système | Fichier PEM des certificats à approuver pour `ADCS_URL`. |
| `ADCS_AUTH` | `ntlm` | `ntlm` (NTLMv2 + channel binding) ou `basic` (HTTPS uniquement, à activer dans IIS). |
| `INFISICAL_URL` | `https://app.infisical.com` | Votre instance Infisical. |
| `INFISICAL_CLIENT_ID` | – | Client ID Universal Auth. |
| `INFISICAL_CLIENT_SECRET` / `INFISICAL_CLIENT_SECRET_FILE` | – | Client secret Universal Auth (**secret**). |
| `INFISICAL_APPLICATION_ID` | – | Application Cert Manager par défaut (UUID). |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | API Docker (utilisez le proxy : `tcp://socket-proxy:2375`). |
| `DOCKER_ENABLED` | `true` | `false` pour travailler uniquement depuis Git, sans accès Docker. |
| `CERTIFICATES_PATH` | – | Fichier, ou dossier de fichiers `.yaml`, déclarant les certificats à maintenir, voir [Fichier de certificats](docs/certificates-file.md). |
| `CERTIFICATES_POLL_INTERVAL` | `30s` | Fréquence de vérification des fichiers de déclaration (une modification lance une passe aussitôt). |
| `GIT_REPOS` | – | Dépôts contenant les fichiers compose, voir [Source Git](docs/git-source.md). |
| `GIT_SSH_KEY` / `GIT_SSH_KEY_FILE` | – | Clé de déploiement SSH en lecture seule (**secret**). |
| `GIT_KNOWN_HOSTS_FILE` | – | `known_hosts` pour les dépôts SSH (obligatoire). |
| `DOMAINS` | – | Les conteneurs et services compose **sans** `certweaver.enable` reçoivent un certificat pour leurs noms Traefik `Host(...)` qui finissent par l'un de ces domaines. Vide : aucune déduction automatique. (`GIT_DOMAINS` est toujours lu.) |
| `GIT_COMPOSE_FILES` | noms `compose*` / `docker-compose*` | Motifs glob des fichiers compose à lire (ex. `stack.yml`). |
| `GIT_POLL_INTERVAL` | `1m` | Fréquence de récupération des dépôts. |
| `GIT_DIR` | `/data/git` | Où les dépôts sont clonés (à garder sur le volume `/data`). |
| `RENEW_BEFORE` | `30d` | Renouvelle quand il reste moins que cette durée (suffixes `d`, `h`, `m`). |
| `RESYNC_INTERVAL` | `1h` | Vérification complète, en plus des événements Docker. |
| `RETRY_AFTER` | `10m` | Pause avant de réessayer une émission en échec. |
| `API_ENABLED` | `false` | Sert l'[API](docs/api.md) : un autre programme demande un certificat par son nom, au lieu que certweaver trouve les noms dans les conteneurs ou Git. Demande `API_TOKEN`, `DOMAINS` et `ADCS_TEMPLATE`. |
| `API_TOKEN` / `API_TOKEN_FILE` | | Jeton Bearer que chaque appel de l'API doit porter (24 caractères ou plus). Secret : préférer la forme `_FILE`. |
| `API_LISTEN` | `:8088` | Adresse d'écoute de l'API. |
| `API_TLS_CERT_FILE`, `API_TLS_KEY_FILE` | | Sert l'API en HTTPS. Sans eux, c'est du HTTP simple : à garder sur un réseau privé. |
| `API_APPLICATIONS` | `INFISICAL_APPLICATION_ID` | Applications Cert Manager dans lesquelles l'API peut importer (séparées par des virgules). |
| `API_WAIT` | `2s` | Durée pendant laquelle un appel attend une émission avant de répondre `pending`. |
| `DELETE_REPLACED` | `false` | Supprime de Cert Manager tout autre certificat actif de même nom dans la même application que celui en service (anciens renouvellements, doublons). Leurs clés privées partent avec eux ; ils ne sont pas révoqués. Demande le droit de suppression, voir [Infisical](docs/setup-infisical.md). |
| `DRY_RUN` | `false` | Journalise ce qui serait émis sans appeler la CA. Avec les identifiants Infisical, lit aussi Cert Manager pour savoir ce qui existe déjà. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |

Options de la ligne de commande : `-check` (teste l'authentification et le template, n'émet rien ; `-v`
affiche l'échange d'authentification, sans secret), `-once` (une seule passe, code 1 en cas d'échec),
`-version`.

## Sécurité

- **Ne montez pas `/var/run/docker.sock` directement.** `:ro` ne rend pas l'API Docker en lecture seule.
  Le `compose.yaml` fourni passe par
  [`tecnativa/docker-socket-proxy`](https://github.com/Tecnativa/docker-socket-proxy) avec seulement
  `CONTAINERS` et `EVENTS`, sur un réseau interne.
- Pour Git, utilisez une **clé de déploiement en lecture seule** et un fichier `known_hosts` : les clés
  d'hôte sont toujours vérifiées et rien du dépôt n'est exécuté (seuls les fichiers compose sont lus).
- Utilisez un **compte de service dédié**, avec `Read` + `Enroll` sur un seul template.
- Préférez les secrets Docker (`./secrets/*`, ignorés par git, voir `compose.secrets.yaml`) aux valeurs en clair dans `.env` pour les mots de passe et la clé de déploiement.
- Les clés privées sont générées en mémoire, envoyées à Infisical et jamais écrites sur disque.
- Gardez `ADCS_URL` en HTTPS et fournissez le certificat de votre CA via `ADCS_CA_BUNDLE`.

Voir [SECURITY.md](SECURITY.md) pour signaler une vulnérabilité.

## Limites

- Web Enrollment d'AD CS uniquement (`/certsrv`), avec des templates qui émettent immédiatement (sans
  approbation). Le template doit autoriser le sujet fourni dans la demande.
- Les anciens certificats ne sont ni révoqués ni supprimés d'Infisical au renouvellement.
- La source Git est interrogée par polling (pas de webhook) et ne résout pas les variables qui n'existent que dans votre outil de déploiement.

## Licence

[MIT](LICENSE) © 2026 ForgeLab

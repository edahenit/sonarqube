# Étude : serveur SonarQube MCP avec SonarQube Server Data Center 2026.5

5 décembre 2026 · EDENE

## Synthèse

**Verdict : GO pour un pilote de 8 semaines, en lecture seule, avec IBM Bob auto-hébergé ou Codex CLI branché sur un LLM interne. NO-GO pour ChatGPT et l'API Responses d'OpenAI** dans un environnement sans sortie Internet.

- Le SonarQube MCP Server ne s'installe pas « dans » le cluster : c'est un composant séparé qui appelle la Web API. Depuis SonarQube Server 2026.3, le cluster peut toutefois l'exposer lui-même sous `https://<URL_LB>/mcp` (mode « Server-hosted »), ce qui simplifie l'accès pour les postes.
- Oracle reste supporté en 2026.5 (19c, 21c, 26ai, XE), avec le pilote JDBC 23.7.0.25.01 ou plus récent.
- La valeur ajoutée est réelle pour un développeur qui travaille avec un agent IA : issues, quality gate, hotspots et couverture deviennent accessibles en langage naturel dans l'IDE. Elle est faible si l'organisation n'a pas d'assistant IA validé.
- Le principal risque n'est pas la charge sur le cluster, mais la sortie de code et de vulnérabilités vers un LLM. Il disparaît si le LLM est hébergé en interne.

### Hypothèses de contexte

| Élément | Valeur retenue | Statut |
| --- | --- | --- |
| Version | SonarQube Server Data Center 2026.5 LTA | Donnée |
| Topologie | 2 nœuds application, 3 nœuds search, load balancer | Donnée (type de LB inconnu) |
| Base de données | Oracle | Donnée |
| Réseau | Aucune sortie Internet ; LLM auto-hébergés disponibles en interne | Donnée |
| TLS | Certificats émis par une autorité de certification interne | Donnée |
| Load balancer | Reverse proxy HTTP(S) de niveau 7 (type F5, HAProxy ou NGINX) | Hypothèse |
| Postes de développement | Windows 11 ou Linux, avec Docker ou Java 21 disponible | Hypothèse |
| IDE | VS Code et IBM Bob IDE ; IntelliJ en second temps | Hypothèse |
| Mode de déploiement | Installation VM (ZIP), pas Kubernetes | Hypothèse |

## 1. Utilité et comparaison

Le SonarQube MCP Server donne à un agent IA un accès outillé aux données SonarQube (issues, quality gates, hotspots, mesures, couverture, règles) via le protocole MCP. Il ne remplace ni l'analyse CI/CD ni SonarQube for IDE : il les rend interrogeables par l'agent.

### Outils exposés (version MCP 1.27.x, compatible 2026.5)

Source : [Tools reference](https://docs.sonarsource.com/sonarqube-mcp-server/reference/tools). Les outils sont groupés en *toolsets*, activables avec `SONARQUBE_TOOLSETS`.

| Toolset | Outils principaux | Écriture | Disponible sur votre 2026.5 DC |
| --- | --- | --- | --- |
| Projects | `search_my_sonarqube_projects`, `list_branches`, `list_pull_requests` | Non | Oui (toujours actif) |
| Issues | `search_sonar_issues_in_projects`, `change_sonar_issue_status` | Oui (changement de statut) | Oui |
| Quality gates | `get_project_quality_gate_status`, `list_quality_gates` | Non | Oui |
| Security Hotspots | `search_security_hotspots`, `show_security_hotspot`, `change_security_hotspot_status` | Oui | Oui (les hotspots sont dépréciés en 2026.5 au profit des Security Issues) |
| Rules | `show_rule` | Non | Oui |
| Measures, Metrics | `get_component_measures`, `search_metrics` | Non | Oui |
| Coverage, Duplications | `search_files_by_coverage`, `get_file_coverage_details`, `search_duplicated_files`, `get_duplications` | Non | Oui |
| Sources | `get_raw_source`, `get_scm_info` | Non | Oui (renvoie du code source à l'agent) |
| Guidelines | `get_guidelines` | Non | Oui |
| Dependency risks | `search_dependency_risks` | Non | Seulement avec Advanced Security |
| Portfolios | `list_portfolios` | Non | Oui |
| Webhooks | `list_webhooks`, `create_webhook` | Oui | Oui |
| System | Outils d'administration du serveur | À vérifier | Server uniquement (détail non lu, page tronquée) |
| Analysis | `analyze_file_list` (via SonarQube for IDE, stdio uniquement), `analyze_code_snippet` (déprécié) | Non | Oui, en mode local |
| Vortex | `run_advanced_code_analysis`, recherche de code, graphes d'appels | Non | Seulement avec un abonnement Sonar Vortex, et pas en mode Server-hosted |
| Architecture | `get_current_architecture`, `architecture_set` | Oui | **Non** : exige SonarQube Server 2026.6 |

`SONARQUBE_READ_ONLY=true` retire tous les outils d'écriture.

### Cas d'usage utiles

- Lister et corriger les issues d'une branche ou d'une pull request directement depuis l'agent, avec l'explication de la règle (`show_rule`).
- Vérifier la quality gate d'une branche avant d'ouvrir une PR.
- Trier les hotspots de sécurité et préparer leur revue.
- Cibler l'écriture de tests sur les fichiers les moins couverts.
- Produire une synthèse qualité multi-projets (portfolios, mesures) pour un responsable.

### Limites

- L'agent ne voit que ce qui a été analysé : sans analyse CI récente de la branche, les réponses sont périmées.
- Le MCP ne déclenche pas d'analyse serveur ; l'analyse locale passe par SonarQube for IDE (`analyze_file_list`) ou Vortex.
- Les outils d'écriture (marquer « faux positif », accepter une issue) contournent la revue humaine si l'agent les appelle sans contrôle.
- La qualité dépend du LLM : un modèle local modeste exploitera moins bien les 40+ outils exposés. Il faut restreindre les toolsets.
- Licence : le serveur est sous Sonar Source-Available License v1.0.1, pas une licence open source ([About](https://docs.sonarsource.com/sonarqube-mcp-server/about-the-mcp-server.md)).

### Comparaison avec les alternatives

| Option | Valeur ajoutée | Effort de mise en place | Sécurité | Coût | Maturité |
| --- | --- | --- | --- | --- | --- |
| **SonarQube MCP Server** | Élevée si un agent IA est utilisé : données Sonar en langage naturel, boucle « trouver, corriger, vérifier » | Faible en local (Docker ou JAR), moyen en mode partagé ou Server-hosted | Bonne si lecture seule et LLM interne ; risque d'exfiltration avec un LLM externe | Inclus (pas de surcoût publié, à confirmer avec Sonar) | Moyenne : produit officiel, évolution très rapide (1.18 à 1.27 entre 2026.3 et 2026.5) |
| **SonarQube for IDE en mode connecté** | Élevée pour tous les développeurs, même sans IA : analyse à la frappe, règles et statuts synchronisés | Faible | Très bonne : pas de LLM | Inclus | Élevée |
| **Web API directe (scripts, agents maison)** | Moyenne : flexible pour du reporting ou de l'automatisation | Élevée : code à écrire et maintenir | Dépend du code ; tokens souvent sur-privilégiés | Coût de développement | Élevée pour l'API, faible pour le code maison |
| **Quality gates dans le CI/CD** | Indispensable : seul contrôle bloquant | Faible (souvent déjà en place) | Très bonne | Inclus | Élevée |
| **AI CodeFix et fonctions IA natives** | Moyenne à élevée : suggestions de correctif dans l'UI et l'IDE | Faible ; Enterprise ou Data Center ; LLM auto-hébergé compatible OpenAI accepté | Bonne avec un LLM interne ([Enable AI CodeFix](https://docs.sonarsource.com/sonarqube-server/instance-administration/ai-features/enable-ai-codefix.md)) | Inclus dans l'édition | Moyenne à élevée |
| **Serveurs MCP communautaires** | Variable | Faible | Faible : code non audité, maintenance incertaine | Gratuit | Faible |

### Verdict

**Le MCP vaut la peine** quand les développeurs utilisent déjà un agent IA validé (IBM Bob, Codex CLI) branché sur un LLM interne, et qu'ils doivent traiter un volume d'issues ou de hotspots important. Il complète alors SonarQube for IDE et les quality gates.

**Il ne vaut pas la peine** sans assistant IA validé, si le seul LLM disponible est externe (ChatGPT, API OpenAI) dans un environnement fermé, ou si le besoin est du reporting (la Web API ou les portfolios suffisent). Il ne remplace jamais la quality gate bloquante du CI.

## 2. Architecture et installation avec un cluster Data Center

### Correction de la formulation

« Installer le MCP sur le cluster » est inexact. Le SonarQube MCP Server est **toujours un processus séparé** (conteneur Docker ou JAR Java 21) qui appelle la Web API SonarQube. Il ne s'installe pas comme un plugin dans les nœuds application ou search.

Depuis SonarQube Server 2026.3, il existe en revanche un mode **Server-hosted** : le conteneur MCP tourne à côté du cluster, et SonarQube Server sert de proxy en exposant ses outils sous `https://<URL_SonarQube>/mcp` ([SonarQube Server-hosted](https://docs.sonarsource.com/sonarqube-mcp-server/setup/sonarqube-server-hosted.md)). Ce mode est disponible en Developer, Enterprise et Data Center. Vu des postes, le MCP semble donc « sur » le cluster, mais il reste un composant à déployer, superviser et mettre à jour.

Autre précision : le transport « HTTP/SSE » est déprécié et non supporté. Le mode partagé utilise **Streamable HTTP**, de préférence en HTTPS ([Self-hosted](https://docs.sonarsource.com/sonarqube-mcp-server/setup/self-hosted.md)).

### Options de déploiement

| Option | Fonctionnement | Avantages | Inconvénients |
| --- | --- | --- | --- |
| **A. Local stdio (Docker ou JAR)** | L'IDE lance le MCP sur le poste ; le MCP appelle `https://<URL_LB>` avec le token de l'utilisateur | Aucun composant serveur ; recommandé par Sonar pour un usage individuel ; seul mode qui permet `analyze_file_list` via SonarQube for IDE et Vortex | Docker ou Java 21 sur chaque poste ; image à distribuer depuis un registre interne ; versions hétérogènes |
| **B. Serveur partagé auto-hébergé (Streamable HTTPS)** | Un conteneur sur une VM dédiée ; chaque client envoie `Authorization: Bearer <token utilisateur>` | Une seule version ; rien à installer sur les postes ; le serveur est sans état, donc réplicable | Une URL et un certificat de plus ; pas d'analyse locale ; HA à construire soi-même |
| **C. Server-hosted (2026.3 et plus)** | Le conteneur MCP tourne sur une VM dédiée ; les deux nœuds application l'exposent sous `/mcp` | Une seule URL (celle du LB), déjà couverte par le certificat interne ; santé visible dans **Administration > System > Agentic Containers > MCP** ; version alignée sur SonarQube | Vortex et analyse locale indisponibles ; un seul conteneur MCP dans l'exemple Data Center de Sonar ; dépendance au cycle de vie de SonarQube |

**Recommandation : option C pour le pilote**, avec l'option A en complément pour les développeurs qui veulent l'analyse locale via SonarQube for IDE.

### Schéma d'architecture (option C, environnement fermé)

![Architecture recommandée : option C, environnement fermé](sonarqube-mcp-architecture.png)

Le poste appelle SonarQube par le load balancer et le LLM interne séparément ; le conteneur MCP, seul composant ajouté, est en couleur. Le code Mermaid ci-dessous décrit le même schéma pour le réutiliser ailleurs.

```mermaid
flowchart LR
  subgraph Poste["Poste développeur"]
    IDE["IBM Bob IDE / VS Code\nou Codex CLI"]
  end
  subgraph LLM["Plateforme IA interne"]
    M["LLM\n(API compatible OpenAI)"]
  end
  subgraph DC["SonarQube Server DC 2026.5"]
    LB["Load balancer\nTLS, CA interne"]
    A1["Nœud app 1\n/mcp proxy"]
    A2["Nœud app 2\n/mcp proxy"]
    S["3 nœuds search\n(Elasticsearch)"]
    DB[("Oracle")]
  end
  MCP["Conteneur sonarqube-mcp\nVM dédiée, port 8443"]
  IDE -- "prompts + résultats d'outils" --> M
  IDE -- "HTTPS /mcp + Bearer token utilisateur" --> LB
  LB --> A1
  LB --> A2
  A1 -- "sonar.mcp.serverUrl" --> MCP
  A2 -- "sonar.mcp.serverUrl" --> MCP
  MCP -- "Web API via URL du LB" --> LB
  A1 --> S
  A2 --> S
  A1 --> DB
  A2 --> DB
```

Point clé : le LLM ne parle jamais directement à SonarQube. C'est le client (IDE ou CLI) qui appelle le MCP, puis transmet les résultats au LLM. Tout ce que renvoie le MCP part donc vers le LLM.

### Prérequis

- SonarQube Server Data Center 2026.5 (mode Server-hosted exige 2026.3 ou plus).
- Une VM Linux pour le conteneur MCP, avec Docker ou Podman, ou Java 21 pour le JAR. Dimensionnement non publié par Sonar ; hypothèse de départ : 2 vCPU, 4 Go de RAM.
- Un registre d'images interne pour mirrorer `sonarsource/sonarqube-mcp` (pas de sortie Internet).
- Un certificat serveur pour le MCP (keystore PKCS12) si l'on chiffre le lien nœuds app vers MCP, et la chaîne de la CA interne.

### Version à utiliser

| SonarQube Server | Version MCP | Tag Docker |
| --- | --- | --- |
| 2026.5 | 1.27.2.5280 | `2026.5.<dernier patch>` |
| 2026.4 | 1.22.0.3040 | `1.22.0.3040` |
| 2026.3 | 1.18.1.2664 | `1.18.1.2664` |

Source : table de compatibilité de la page [SonarQube Server-hosted](https://docs.sonarsource.com/sonarqube-mcp-server/setup/sonarqube-server-hosted.md).

### Étapes détaillées (option C)

1. **Mirrorer l'image** depuis une zone connectée vers le registre interne :

```bash
docker pull sonarsource/sonarqube-mcp:2026.5.<patch>
docker tag  sonarsource/sonarqube-mcp:2026.5.<patch> registry.interne/sonar/sonarqube-mcp:2026.5.<patch>
docker push registry.interne/sonar/sonarqube-mcp:2026.5.<patch>
```

2. **Lancer le conteneur MCP** sur la VM dédiée, en HTTPS, avec la CA interne montée pour qu'il fasse confiance au certificat du LB :

```bash
docker run -d --name sonarqube-mcp --init --restart unless-stopped \
  -p 8443:8443 \
  -v /etc/sonar-mcp/keystore.p12:/etc/ssl/mcp/keystore.p12:ro \
  -v /etc/pki/ca-interne/:/usr/local/share/ca-certificates/:ro \
  -e SONARQUBE_TRANSPORT=https \
  -e SONARQUBE_HTTP_HOST=0.0.0.0 \
  -e SONARQUBE_HTTP_PORT=8443 \
  --env-file /etc/sonar-mcp/secrets.env \
  -e SONARQUBE_URL=https://sonarqube.interne.example \
  -e SONARQUBE_READ_ONLY=true \
  -e SONARQUBE_TOOLSETS=issues,quality-gates,rules,measures,security-hotspots,coverage \
  -e TELEMETRY_DISABLED=true \
  registry.interne/sonar/sonarqube-mcp:2026.5.<patch>
```

Note : la variable documentée pour le mot de passe du keystore est `SONARQUBE_HTTPS_KEYSTORE_PASSWORD` (défaut `sonarlint`, à changer). Elle n'a pas d'équivalent « fichier » documenté : passez-la par un fichier d'environnement protégé (`--env-file`, droits 600). Les noms exacts des toolsets (`quality-gates`, `security-hotspots`) sont à vérifier dans la [référence des variables](https://docs.sonarsource.com/sonarqube-mcp-server/reference/environment-variables). Aucun token de service n'est nécessaire : chaque requête porte le token de l'utilisateur.

3. **Activer le proxy MCP sur les deux nœuds application**, dans `conf/sonar.properties` de chacun, puis redémarrer les nœuds un par un :

```properties
# Identique sur les 2 nœuds application
sonar.mcp.enabled=true
sonar.mcp.serverUrl=https://sonar-mcp.interne.example:8443
sonar.mcp.healthCheckInterval=30
```

Si `serverUrl` est en HTTPS, la JVM des nœuds application doit faire confiance à la CA interne (truststore Java de SonarQube). Non détaillé dans la doc Sonar pour le mode VM : à vérifier en pilote.

4. **Load balancer** : vérifier que le chemin `/mcp` est relayé vers les nœuds app sans buffering de réponse, avec un timeout d'au moins 120 s, et que l'en-tête `Authorization` est transmis.
5. **Vérifier** dans **Administration > System > Agentic Containers > MCP** que le statut est *Enabled* et *Healthy*.
6. **Côté postes** : chaque développeur génère un token dans **My Account > Security** et configure son client sur `https://sonarqube.interne.example/mcp` (exemples en section 4).

### Token et permissions minimales

- **Type** : token **utilisateur** uniquement. Les tokens de projet, globaux et d'organisation ne fonctionnent pas ([Environment variables](https://docs.sonarsource.com/sonarqube-mcp-server/reference/environment-variables)).
- **Permissions** : le MCP hérite des droits de l'utilisateur. Pour la lecture, la permission *Browse* sur les projets suffit ; *See Source Code* est nécessaire pour `get_raw_source`. Les changements de statut exigent *Administer Issues* ou *Administer Security Hotspots*. Ce mapping outil par outil n'est pas publié par Sonar : il est déduit des permissions de la Web API.
- **Bonne pratique** : date d'expiration de 30 à 90 jours, un token dédié au MCP par utilisateur (nommé `mcp-<poste>`), jamais de compte administrateur.

### TLS et certificats internes

| Composant | Ce qui doit faire confiance à la CA interne | Comment |
| --- | --- | --- |
| Conteneur MCP | Certificat du LB SonarQube | Monter la CA dans `/usr/local/share/ca-certificates/` (`.crt` ou `.pem`) |
| JAR MCP sur poste Windows | Certificat du LB | `-Djavax.net.ssl.trustStore=<chemin> -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=<mdp>` (le magasin Windows n'est pas lu) |
| Nœuds app SonarQube | Certificat du MCP (si HTTPS) | Truststore Java de SonarQube (à vérifier) |
| Codex CLI | Certificat du LB et du LLM | `CODEX_CA_CERTIFICATE=/chemin/ca-interne.pem` ([Environment variables](https://learn.chatgpt.com/docs/config-file/environment-variables.md)) |
| IBM Bob IDE | Certificat du LB et de Bob self-hosted | CA dans le magasin système du poste (exigé par Bob self-hosted) |

Source : [Environment considerations](https://docs.sonarsource.com/sonarqube-mcp-server/setup/environment-considerations.md).

### Proxy

Sans sortie Internet, aucun proxy n'est nécessaire pour le MCP. Si les postes ont un proxy configuré par défaut, exclure les hôtes internes : `-Dhttp.nonProxyHosts="localhost|127.0.0.1|*.interne.example"`. Les propriétés `https.proxyHost` et `https.proxyPort` sont supportées si besoin. Désactiver la télémétrie (`TELEMETRY_DISABLED=true`) pour éviter des tentatives de connexion sortantes inutiles.

### Haute disponibilité

- Sonar ne publie pas de guide HA pour le MCP ; l'exemple Data Center utilise un seul conteneur.
- Le serveur étant sans état, deux conteneurs derrière une VIP interne sont techniquement possibles. **Non vérifié** : à confirmer avec le support Sonar.
- Une panne du MCP n'affecte ni l'analyse ni l'interface SonarQube : seuls les agents perdent l'accès. Pour un pilote, un seul conteneur avec redémarrage automatique suffit.

### Mises à jour

- Le tag Docker suit la version de SonarQube à partir de 2026.5 : appliquer le dernier patch `2026.5.x` à chaque patch SonarQube.
- Mettre à jour le MCP dans la même fenêtre que SonarQube, après le redémarrage des nœuds app.
- En mode local (option A), figer le tag dans la configuration distribuée aux postes : ne pas utiliser `--pull=always` ni `latest` en environnement fermé.

## 3. Impact

### Charge sur le cluster

La charge ajoutée est modérée et comparable à celle de l'interface web, mais elle est en rafales : un agent peut enchaîner des dizaines d'appels en quelques secondes. Sonar ne publie aucun chiffre de charge pour le MCP ; les éléments ci-dessous sont des estimations à mesurer pendant le pilote.

| Composant | Outils qui le sollicitent | Effet attendu | Mesure de prévention |
| --- | --- | --- | --- |
| Nœuds application | Tous (chaque outil = un ou plusieurs appels Web API) ; en mode Server-hosted, le nœud relaie aussi le trafic `/mcp` | Hausse de threads HTTP et de CPU lors des rafales | Limitation de débit au LB sur `/mcp` et `/api/` par token ou IP |
| Elasticsearch (3 nœuds search) | `search_sonar_issues_in_projects`, `search_security_hotspots`, recherche de projets | Requêtes de recherche multi-projets potentiellement coûteuses | Limiter le périmètre (clé de projet par défaut via `SONARQUBE_PROJECT_KEY` en local) |
| Oracle | `get_component_measures`, `get_raw_source`, `get_scm_info`, quality gates | Lectures supplémentaires, surtout sur les sources et le blame | Surveiller les sessions et requêtes les plus lourdes côté DBA |
| Moteur de calcul (Compute Engine) | Aucun : le MCP ne déclenche pas d'analyse serveur | Négligeable | Rien |

Risque de surcharge : SonarQube Server ne documente pas de limitation de débit native de la Web API (non trouvé dans la doc 2026.5). La protection doit donc venir du load balancer. Hypothèse de départ pour le pilote : 60 requêtes par minute et par utilisateur sur `/mcp`, à ajuster.

### Sécurité

**Le risque principal est la circulation de données sensibles vers le LLM.** Tout ce que renvoie un outil (extrait de code, description de vulnérabilité, chemin de fichier, auteur d'un commit) entre dans le contexte du modèle.

| Sujet | Risque | Mesure |
| --- | --- | --- |
| Tokens | Token utilisateur stocké en clair dans un fichier de configuration IDE | Variable d'environnement ou coffre (`bearer_token_env_var` dans Codex) ; expiration 30 à 90 jours ; révocation dans **My Account > Security** |
| Moindre privilège | L'agent agit avec tous les droits de l'utilisateur | `SONARQUBE_READ_ONLY=true` ; toolsets restreints ; pas de compte admin ; côté client, ne pas pré-autoriser les outils d'écriture (`alwaysAllow`) |
| Données vers le LLM | Code et vulnérabilités non corrigées envoyés à un tiers | LLM interne uniquement (imposé par votre réseau) ; exclure le toolset `sources` si le code ne doit pas sortir de l'IDE |
| Injection de prompt | Un message de commit ou un commentaire malveillant lu par l'agent peut détourner ses actions | Lecture seule ; validation humaine de toute action d'écriture |
| Transport | Token intercepté | HTTPS de bout en bout ; HTTP non chiffré déconseillé par Sonar |
| Journalisation et audit | Peu de traçabilité sur ce que l'agent a consulté | Logs d'accès du LB (utilisateur, chemin, code retour) ; logs du conteneur MCP (`SONARQUBE_DEBUG_ENABLED` en pilote seulement) ; `access.log` de SonarQube ; logs de la passerelle LLM interne |

### Licence et conformité

- **Licence SonarQube Data Center** : la doc ne mentionne aucun surcoût ni décompte de lignes lié au MCP. Le mode Server-hosted est annoncé comme disponible sur toutes les éditions commerciales. Sonar Vortex, en revanche, exige un abonnement séparé. **À confirmer par écrit** avec votre contact Sonar.
- **Licence du MCP** : Sonar Source-Available License v1.0.1 ; l'usage est régi par le Sonar Primary Customer Agreement. Une revue juridique rapide est conseillée.
- **Télémétrie Sonar** : anonyme selon Sonar (pas d'IP ni de code), désactivable avec `TELEMETRY_DISABLED=true`.
- **Souveraineté avec OpenAI** : ChatGPT et l'API Responses traitent les données dans l'infrastructure d'OpenAI. Avec `store=true`, les données sont conservées 30 jours sauf Zero Data Retention ([MCP servers](https://developers.openai.com/api/docs/guides/tools-connectors-mcp.md)). Incompatible avec votre contrainte « aucune sortie Internet ».
- **Souveraineté avec IBM** : IBM Bob self-hosted (GA en septembre 2026) garde code et contexte dans votre environnement avec un modèle auto-hébergé, y compris en air-gap. Seul le nombre d'utilisateurs actifs est remonté, manuellement en mode déconnecté ([annonce IBM](https://www.ibm.com/new/announcements/ibm-bob-expands-to-self-hosted-environments-for-sensitive-and-mission-critical-enterprise-software)).

### Exploitation

- **Supervision** : statut *Healthy* dans **Administration > System > Agentic Containers > MCP** ; sonde HTTP sur le conteneur ; métriques du LB sur `/mcp` (volume, latence, erreurs 401 et 5xx).
- **Montée de version** : MCP aligné sur SonarQube depuis 2026.5 (tags `2026.5.x`). Le MCP évolue vite : relire les notes de version à chaque patch, car des outils changent ou sont dépréciés.
- **Support éditeur** : le MCP est un produit SonarSource documenté dans la doc officielle. Le niveau de support contractuel pour le MCP dans un contrat Data Center n'est pas précisé publiquement : **à vérifier**. Les serveurs MCP communautaires ne sont pas supportés.

## 4. Utilisation avec IBM Bob et OpenAI

Dans votre contexte sans sortie Internet, deux clients sont utilisables : **IBM Bob** (avec Bob self-hosted) et **Codex CLI** branché sur un LLM interne. ChatGPT et l'API Responses hébergée par OpenAI ne le sont pas.

| Client | Modèle | Applicable chez vous | Raison |
| --- | --- | --- | --- |
| IBM Bob IDE ou Bob Shell | Bob self-hosted (Nemotron, Poolside Laguna, Mistral Medium pour Z) | **Oui** | Modèle et plateforme dans votre réseau ; le MCP est appelé depuis le poste |
| Codex CLI | LLM interne via `model_providers` | **Oui, sous réserve** | Le MCP est appelé localement ; le LLM interne doit exposer une API compatible attendue par Codex |
| OpenAI Agents SDK | LLM interne compatible OpenAI | **Oui, sous réserve** | Le client MCP tourne dans votre code ; à valider |
| ChatGPT (MCP personnalisé) | Modèles OpenAI | **Non** | Le serveur doit être public ou joint via Secure MCP Tunnel, qui exige une sortie HTTPS vers `api.openai.com:443` |
| API Responses, outil `mcp` | Modèles OpenAI | **Non** | Même contrainte ; le code et les vulnérabilités partiraient chez OpenAI |

### IBM Bob

**Fichiers de configuration** ([MCP in Bob](https://bob.ibm.com/docs/ide/configuration/mcp/mcp-in-bob)) :

- Global : `~/.bob/settings/mcp.json`
- Projet : `.bob/mcp.json` à la racine du dépôt (prioritaire en cas de conflit de nom ; à ne pas versionner s'il contient un token).

**Exemple 1 : MCP Server-hosted (option C), configuration globale**

```json
{
  "mcpServers": {
    "sonarqube": {
      "type": "streamable-http",
      "url": "https://sonarqube.interne.example/mcp",
      "headers": {
        "Authorization": "Bearer <TOKEN_UTILISATEUR_SONARQUBE>"
      },
      "alwaysAllow": [
        "search_sonar_issues_in_projects",
        "get_project_quality_gate_status",
        "show_rule"
      ],
      "disabled": false
    }
  }
}
```

`alwaysAllow` ne liste que des outils de lecture : Bob demandera confirmation pour tout le reste. La doc Bob ne précise pas si une variable d'environnement peut remplacer le token en clair dans `headers` : **à vérifier**. À défaut, protéger le fichier (droits utilisateur seulement).

**Exemple 2 : MCP local en Docker (option A)**

```json
{
  "mcpServers": {
    "sonarqube-local": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm", "--init",
        "-e", "SONARQUBE_TOKEN",
        "-e", "SONARQUBE_URL",
        "-e", "SONARQUBE_READ_ONLY",
        "-e", "TELEMETRY_DISABLED",
        "-v", "/etc/pki/ca-interne/:/usr/local/share/ca-certificates/:ro",
        "registry.interne/sonar/sonarqube-mcp:2026.5.<patch>"
      ],
      "env": {
        "SONARQUBE_TOKEN": "<TOKEN_UTILISATEUR_SONARQUBE>",
        "SONARQUBE_URL": "https://sonarqube.interne.example",
        "SONARQUBE_READ_ONLY": "true",
        "TELEMETRY_DISABLED": "true"
      },
      "disabled": false
    }
  }
}
```

**Bob self-hosted** : backend sur OpenShift, un seul modèle d'inférence à la fois, modèle de garde-fou `openai/gpt-oss-20b` exigé en air-gap, endpoint compatible OpenAI servi par vLLM ou TGI ([Supported models](https://bob.ibm.com/docs/ide/enterprise/on-premises/model-gateway/supported-models)). La documentation consultée ne dit pas explicitement que le MCP fonctionne à l'identique en self-hosted : c'est probable (c'est une fonction du client IDE), mais **à confirmer avec IBM**. Votre LLM interne actuel n'est utilisable par Bob que s'il figure dans la liste supportée.

**Prompts utiles dans Bob**

```text
1. "Liste les issues bloquantes et critiques ouvertes du projet <cle-projet> sur la branche <branche>, groupées par règle. Pour chaque règle, explique-la avec show_rule et propose un correctif dans le code local. Ne change aucun statut dans SonarQube."

2. "Avant que j'ouvre la PR : donne le statut de la quality gate de la branche <branche> du projet <cle-projet>. Si elle échoue, liste les conditions en échec et les issues qui en sont la cause."

3. "Trouve les 10 fichiers les moins couverts du projet <cle-projet> qui ont aussi des issues de fiabilité, et propose les tests unitaires à écrire en priorité."

4. "Liste les hotspots de sécurité à revoir sur <cle-projet>, classés par probabilité de vulnérabilité, avec pour chacun le risque et la question à se poser lors de la revue."

5. "Résume l'état qualité du portfolio <portfolio> : quality gates en échec, dette technique et nouvelles vulnérabilités du dernier mois."
```

### OpenAI Codex CLI avec un LLM interne

Codex lit `~/.codex/config.toml` ou `.codex/config.toml` dans un projet de confiance ([MCP](https://learn.chatgpt.com/docs/extend/mcp.md?surface=cli), [Advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced.md)).

```toml
# ~/.codex/config.toml

# 1. Modèle : LLM auto-hébergé interne (aucune sortie Internet)
model = "<nom-du-modele-interne>"
model_provider = "llm_interne"

[model_providers.llm_interne]
name = "LLM interne"
base_url = "https://llm.interne.example/v1"   # passerelle vLLM, LiteLLM, etc.
env_key = "LLM_INTERNE_API_KEY"               # clé lue dans l'environnement
wire_api = "responses"                         # voir note ci-dessous

# 2. MCP SonarQube exposé par le cluster (option C)
[mcp_servers.sonarqube]
url = "https://sonarqube.interne.example/mcp"
bearer_token_env_var = "SONARQUBE_TOKEN"      # token utilisateur, jamais en clair ici
enabled_tools = [
  "search_my_sonarqube_projects",
  "search_sonar_issues_in_projects",
  "get_project_quality_gate_status",
  "show_rule",
  "get_component_measures",
  "search_files_by_coverage"
]
startup_timeout_sec = 20
tool_timeout_sec = 60

# Variante : MCP local en Docker (option A)
# [mcp_servers.sonarqube_local]
# command = "docker"
# args = ["run", "-i", "--rm", "--init", "-e", "SONARQUBE_TOKEN", "-e", "SONARQUBE_URL",
#         "-e", "TELEMETRY_DISABLED=true", "-e", "SONARQUBE_READ_ONLY=true",
#         "registry.interne/sonar/sonarqube-mcp:2026.5.<patch>"]
# env_vars = ["SONARQUBE_TOKEN"]
# [mcp_servers.sonarqube_local.env]
# SONARQUBE_URL = "https://sonarqube.interne.example"
```

Variables à définir sur le poste :

```bash
export CODEX_CA_CERTIFICATE=/etc/pki/ca-interne/ca-bundle.pem   # CA interne
export LLM_INTERNE_API_KEY=<cle-passerelle-llm>
export SONARQUBE_TOKEN=<token-utilisateur-sonarqube>
```

**Points incertains** : la doc ne montre que `wire_api = "responses"`. Votre LLM interne doit donc probablement exposer l'API Responses ; sinon, placer une passerelle (LiteLLM, par exemple) qui la traduit. La qualité de l'agent dépendra fortement du modèle ; un modèle mal entraîné à l'appel d'outils sera décevant. Codex peut aussi tenter des connexions sortantes (mises à jour, télémétrie) : aucune variable de désactivation n'est documentée sur la page consultée, à vérifier.

### OpenAI Agents SDK avec un LLM interne (non vérifié)

Pour un agent maison (par exemple un bot de revue de PR), le SDK Agents permet d'utiliser un client MCP local et un modèle compatible OpenAI interne. L'exemple ci-dessous suit les API connues du SDK Python, mais **n'a pas été vérifié dans la doc officielle pendant cette étude**.

```python
import asyncio, os
from openai import AsyncOpenAI
from agents import Agent, Runner, OpenAIChatCompletionsModel, set_tracing_disabled
from agents.mcp import MCPServerStreamableHttp

set_tracing_disabled(True)  # le tracing exporte vers OpenAI par défaut : à couper en réseau fermé

client = AsyncOpenAI(base_url="https://llm.interne.example/v1",
                     api_key=os.environ["LLM_INTERNE_API_KEY"])

async def main():
    async with MCPServerStreamableHttp(
        name="sonarqube",
        params={
            "url": "https://sonarqube.interne.example/mcp",
            "headers": {"Authorization": f"Bearer {os.environ['SONARQUBE_TOKEN']}"},
        },
    ) as sonar:
        agent = Agent(
            name="Revue qualité",
            instructions="Tu analyses la quality gate et les issues SonarQube. Lecture seule.",
            model=OpenAIChatCompletionsModel(model="<modele-interne>", openai_client=client),
            mcp_servers=[sonar],
        )
        r = await Runner.run(agent, "Statut de la quality gate du projet <cle> sur la branche <branche> ?")
        print(r.final_output)

asyncio.run(main())
```

Pour les certificats internes, définir `SSL_CERT_FILE` ou passer un client HTTP configuré avec la CA interne.

### ChatGPT et API Responses : pourquoi c'est exclu

- **ChatGPT** accepte un serveur MCP personnalisé (Streamable HTTP ou SSE, OAuth ou sans authentification) par une URL publique ou par Secure MCP Tunnel ([Developer mode](https://developers.openai.com/api/docs/guides/developer-mode.md)).
- **API Responses** : l'outil `type: "mcp"` attend un `server_url` joignable sur Internet, ou un `tunnel_id` ([MCP servers](https://developers.openai.com/api/docs/guides/tools-connectors-mcp.md)).
- **Secure MCP Tunnel** évite d'ouvrir un port entrant, mais le `tunnel-client` doit sortir en HTTPS vers `api.openai.com:443` ([Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md)).
- Dans tous les cas, les résultats d'outils (code, vulnérabilités) sont traités par les modèles d'OpenAI. C'est contraire à votre contrainte.

Pour mémoire, si la contrainte évoluait, la déclaration côté API Responses serait :

```json
{
  "type": "mcp",
  "server_label": "sonarqube",
  "tunnel_id": "<id-du-tunnel>",
  "authorization": "<token-utilisateur-sonarqube>",
  "allowed_tools": ["get_project_quality_gate_status", "search_sonar_issues_in_projects"],
  "require_approval": "always"
}
```

Le champ `authorization` est prévu pour un jeton OAuth ; l'acceptation d'un token SonarQube à cet endroit n'est **pas vérifiée**.

## 5. Recommandation finale

**GO conditionnel pour un pilote de 8 semaines**, en lecture seule, mode Server-hosted, avec IBM Bob self-hosted ou Codex CLI sur LLM interne. **NO-GO** pour ChatGPT, l'API Responses et tout LLM externe tant que la contrainte réseau s'applique.

Arguments du GO :

- Produit officiel SonarSource, aligné sur la version 2026.5 et supporté en Data Center.
- Coût d'infrastructure faible : un conteneur sur une VM, aucun changement sur les nœuds search ni sur Oracle.
- Le risque majeur (sortie de données) est neutralisé par l'usage exclusif de LLM internes.
- Réversible : `sonar.mcp.enabled=false` et arrêt du conteneur suffisent à tout couper.

Conditions du GO : un assistant IA déjà validé en interne, un LLM interne capable d'appeler des outils de façon fiable, et une confirmation écrite de Sonar sur la licence et le support.

### Plan de pilote

| Phase | Semaines | Contenu | Livrable |
| --- | --- | --- | --- |
| Préparation | 1 à 2 | Mirroring de l'image, VM MCP, `sonar.mcp.*` sur les 2 nœuds app, règles LB sur `/mcp`, mesure de référence de la charge | MCP *Healthy* en pré-production puis production |
| Pilote | 3 à 6 | 8 à 15 développeurs volontaires, 2 à 3 équipes, 3 à 5 projets ; lecture seule ; Bob et Codex CLI | Journal d'usage, retours hebdomadaires |
| Bilan | 7 à 8 | Analyse des indicateurs, revue sécurité, décision d'extension | Rapport go / no-go généralisation |

### Indicateurs de succès

| Indicateur | Cible | Source |
| --- | --- | --- |
| Délai médian de correction des nouvelles issues | -20 % par rapport aux 2 mois précédents | Web API SonarQube |
| PR ouvertes avec une quality gate déjà verte | +15 points | SonarQube et outil de revue de code |
| Hotspots revus sur les projets pilotes | +30 % | SonarQube |
| Satisfaction des développeurs | Au moins 3,5 sur 5 | Questionnaire de fin de pilote |
| Latence p95 de la Web API pendant le pilote | Dégradation inférieure à 10 % | Monitoring LB et nœuds app |
| Incidents de sécurité (token exposé, action d'écriture non voulue) | Zéro | Revue des logs |

Les cibles chiffrées sont des propositions à ajuster avec vos équipes.

### Risques et mesures

| Risque | Probabilité | Impact | Mesure |
| --- | --- | --- | --- |
| LLM interne peu performant sur l'appel d'outils | Moyenne | Élevé | Restreindre à 6 ou 8 outils ; tester 2 modèles en phase 1 |
| Rafales d'appels qui dégradent la Web API | Faible | Moyen | Limitation de débit au LB ; surveillance de la latence p95 |
| Fuite de token SonarQube | Moyenne | Moyen | Tokens dédiés et expirant ; variables d'environnement ; pas de token dans Git |
| Action d'écriture non voulue (faux positif, issue acceptée) | Faible en lecture seule | Élevé | `SONARQUBE_READ_ONLY=true` ; pas d'`alwaysAllow` sur les outils d'écriture |
| Injection de prompt via code ou commentaires | Faible | Moyen | Lecture seule ; validation humaine des modifications de code |
| Évolution rapide du MCP (outils renommés ou dépréciés) | Élevée | Faible | Tag figé ; relecture des notes de version à chaque patch |
| MCP non couvert par le support contractuel | Inconnue | Moyen | Confirmation écrite de Sonar avant la généralisation |
| Point unique de défaillance (un seul conteneur MCP) | Faible | Faible | Redémarrage automatique ; l'analyse et l'UI ne dépendent pas du MCP |

## 6. Compléments d'exploitation

Ces compléments précisent l'option C (MCP exposé par le cluster) dans votre contexte : nœuds application sur VMs avec Apache en frontal, sans Docker. Les configurations Apache et systemd ci-dessous n'ont pas été testées : elles sont à valider en préproduction.

### 6.1 Rediriger `/mcp` avec l'Apache des nœuds application

**Montage 1 (recommandé) : Apache transmet tout à SonarQube, qui relaie `/mcp`.**

Apache envoie `/mcp` à SonarQube sur le port 9000, comme le reste du trafic. SonarQube contacte ensuite le MCP grâce à `sonar.mcp.serverUrl`. C'est le seul montage décrit par Sonar.

Chemin d'une requête :

1. Le poste appelle `https://sonarqube.interne.example/mcp` avec `Authorization: Bearer <token>`.
2. Le load balancer envoie la requête au nœud app 1 ou 2.
3. L'Apache du nœud la transmet à SonarQube sur `127.0.0.1:9000`.
4. SonarQube la relaie au conteneur MCP (`sonar.mcp.serverUrl`).
5. Le MCP interroge la Web API par l'adresse du load balancer ; la réponse refait le chemin inverse.

Sur chaque nœud app, côté SonarQube (`conf/sonar.properties`, puis redémarrer les nœuds l'un après l'autre) :

```properties
sonar.mcp.enabled=true
sonar.mcp.serverUrl=https://sonar-mcp.interne.example:8443
```

Sur chaque nœud app, côté Apache, aucune règle dédiée à `/mcp` n'est nécessaire :

```apache
ProxyTimeout 120                       # appels d'outils parfois longs
ProxyPass        / http://127.0.0.1:9000/ flushpackets=on
ProxyPassReverse / http://127.0.0.1:9000/
# Ne pas supprimer ni réécrire l'en-tête Authorization
# (aucune directive "RequestHeader unset Authorization")
```

- `flushpackets=on` envoie la réponse au fur et à mesure, utile si le MCP renvoie un flux.
- Apache transmet l'en-tête `Authorization` par défaut ; vérifier qu'aucune règle ne le retire.
- Si `serverUrl` est en HTTPS, c'est la JVM de SonarQube, pas Apache, qui doit faire confiance à la CA interne.
- Avantage : l'état du MCP reste visible dans **Administration > System > Agentic Containers > MCP**.
- Limite : chaque requête MCP passe par SonarQube ; si un nœud app tombe, le load balancer bascule sur l'autre.

**Montage 2 (alternative) : Apache envoie `/mcp` directement au conteneur MCP.**

Possible parce que le MCP est sans état : chaque requête porte le token de l'utilisateur.

```apache
# Modules : proxy, proxy_http, ssl
SSLProxyEngine on
SSLProxyCACertificateFile /etc/pki/ca-interne/ca-bundle.pem   # CA interne

# Bloc /mcp AVANT le ProxyPass / vers SonarQube (la règle la plus précise d'abord)
ProxyPass        /mcp https://sonar-mcp.interne.example:8443/mcp flushpackets=on timeout=120
ProxyPassReverse /mcp https://sonar-mcp.interne.example:8443/mcp

ProxyPass        /    http://127.0.0.1:9000/
ProxyPassReverse /    http://127.0.0.1:9000/
```

- Mettre `sonar.mcp.enabled=false` pour éviter deux chemins concurrents ; l'état du MCP n'apparaît plus dans l'administration SonarQube.
- La limitation de débit se fait dans Apache (`mod_qos` ou `mod_evasive` ; `mod_ratelimit` ne limite que la bande passante).
- À retenir seulement si le relais de SonarQube pose problème (délais, flux) ou pour découpler le MCP du cycle de vie de SonarQube.

### 6.2 Load balancer et appels du MCP vers la Web API

Le MCP appelle la Web API (`/api/...`) à l'adresse `SONARQUBE_URL`, celle du load balancer. Pour le load balancer, c'est un client HTTPS ordinaire : sa configuration ne change pas. Points à vérifier :

- **Pare-feu** : la VM MCP doit joindre l'adresse du load balancer en 443.
- **Liste d'IP autorisées ou WAF** : ajouter l'IP de la VM MCP si le load balancer filtre par adresse source.
- **Limitation de débit par IP** : tous les appels des développeurs sortent de la VM MCP avec une seule IP. Exempter cette IP, ou baser la limite sur l'en-tête `Authorization`.
- **Certificat** : le MCP doit faire confiance à la CA interne qui signe le certificat du load balancer (réglé côté MCP).

Pointer `SONARQUBE_URL` directement sur un nœud app est possible, mais sans bascule si ce nœud tombe. L'adresse du load balancer est recommandée.

### 6.3 Installer le MCP sans Docker : JAR et systemd

Sonar propose trois modes d'installation pour le mode Server-hosted : Docker Compose, Helm et JAR ([doc](https://docs.sonarsource.com/sonarqube-mcp-server/setup/sonarqube-server-hosted.md)). Sans Docker dans le cluster actuel, le JAR (Java 21) lancé comme service systemd sur une VM dédiée est recommandé.

| Critère | JAR + systemd | Docker |
| --- | --- | --- |
| Prérequis | Java 21 (comme SonarQube 2026.5) | Docker ou Podman à installer et maintenir |
| Documentation Sonar | Plus succincte | La plus fournie |
| Certificats internes | Magasin de certificats Java à déclarer | Dossier monté dans le conteneur |
| Mise à jour | Remplacer le JAR, redémarrer le service | Changer la version de l'image |
| Environnement fermé | Fichier à transférer depuis une zone connectée | Image à copier dans un registre interne |

```ini
# /etc/systemd/system/sonarqube-mcp.service
[Unit]
Description=SonarQube MCP Server
After=network-online.target

[Service]
User=sonarmcp
EnvironmentFile=/etc/sonar-mcp/mcp.env        # droits 600 : mots de passe du keystore et du truststore
Environment=SONARQUBE_TRANSPORT=https
Environment=SONARQUBE_HTTP_HOST=0.0.0.0
Environment=SONARQUBE_HTTP_PORT=8443
Environment=SONARQUBE_HTTPS_KEYSTORE_PATH=/etc/sonar-mcp/keystore.p12
Environment=SONARQUBE_URL=https://sonarqube.interne.example
Environment=SONARQUBE_READ_ONLY=true
Environment=TELEMETRY_DISABLED=true
Environment=STORAGE_PATH=/var/lib/sonar-mcp
ExecStart=/usr/lib/jvm/java-21/bin/java \
  -Djavax.net.ssl.trustStore=/etc/sonar-mcp/truststore.p12 \
  -Djavax.net.ssl.trustStoreType=PKCS12 \
  -Djavax.net.ssl.trustStorePassword=${TRUSTSTORE_PWD} \
  -jar /opt/sonar-mcp/sonarqube-mcp-server-1.27.2.5280.jar
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Points à vérifier : l'adresse officielle de téléchargement du JAR (non trouvée), le nom exact du fichier JAR (supposé), et `STORAGE_PATH`, obligatoire hors conteneur.

### 6.4 Pourquoi `SONARQUBE_READ_ONLY=true` pendant le pilote

Ce paramètre retire au MCP tous les outils qui modifient SonarQube : `change_sonar_issue_status`, `change_security_hotspot_status`, `create_webhook`, ainsi que `architecture_set`, `toggle_automatic_analysis` et `start_agentic_readiness_assessment`.

- **Risque évité** : un agent peut marquer une issue gênante comme « faux positif » pour faire passer la quality gate, ou être poussé par un commentaire piégé à accepter des vulnérabilités.
- **Limiter le token ne suffit pas** : le MCP agit avec les droits de l'utilisateur. La lecture seule bloque ces actions sur le serveur MCP, quels que soient les droits du token.
- **Perte minime** : les usages du pilote (lister, corriger dans le code, vérifier la quality gate, cibler les tests) ne demandent que de la lecture.
- **Après le pilote** : réactiver l'écriture pour quelques utilisateurs seulement, avec validation humaine à chaque appel (jamais dans `alwaysAllow` de Bob ni dans une approbation automatique de Codex).

### 6.5 Rappel sur les flux du cluster Data Center

Les nœuds search ne se connectent pas à la base. Seuls les nœuds application utilisent Oracle et Elasticsearch ([Network rules 2026.5](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/network-security/network-rules)) :

| Source | Destination | Port |
| --- | --- | --- |
| Load balancer ou reverse proxy | Nœud app | 9000 |
| Nœud app | Nœud search | 9001 |
| Nœud search | Nœud search | 9002 |
| Nœud app | Nœud app | 9003 |
| Nœud app | Oracle | 1521 ou port d'écoute (non listé par Sonar, mais nécessaire) |


## Questions ouvertes et points non vérifiés

### Questions pour vous

1. Quel est le type de load balancer (F5, HAProxy, NGINX, autre) ? Peut-il limiter le débit par chemin et transmettre l'en-tête `Authorization` ?
2. Quels OS et IDE sur les postes (Windows, Linux, macOS ; VS Code, IntelliJ, Bob IDE) ? Docker est-il autorisé sur les postes ?
3. IBM Bob self-hosted est-il déjà déployé ou prévu (OpenShift disponible) ? Sinon, quel assistant IA est validé aujourd'hui ?
4. Quels LLM auto-hébergés sont disponibles (nom, taille, moteur de service, API Chat Completions ou Responses) ?
5. Le cluster est-il installé en ZIP sur VM ou en conteneurs ? Cela change la façon de déployer le MCP.
6. Disposez-vous de l'option Advanced Security ou d'un abonnement Sonar Vortex ?
7. Le code source peut-il être envoyé au LLM interne, ou faut-il exclure le toolset `sources` ?
8. Quelle version d'Oracle et quel jeu de caractères sont en place (exigences 2026.5 : 19c, 21c ou 26ai, UTF8, `MAX_STRING_SIZE=STANDARD`, pilote JDBC 23.7.0.25.01 ou plus) ?

### Points non vérifiés

| Point | Statut |
| --- | --- |
| Haute disponibilité avec plusieurs conteneurs MCP derrière une VIP | Non documenté par Sonar |
| Absence d'impact sur la licence Data Center et couverture par le support | À confirmer avec Sonar |
| Confiance des nœuds app envers un MCP en HTTPS avec CA interne (installation VM) | Non détaillé dans la doc |
| Liste exacte des noms de toolsets pour `SONARQUBE_TOOLSETS` | À vérifier dans la référence |
| Outils du toolset System | Page de référence lue partiellement |
| Support du MCP dans Bob self-hosted et token en variable d'environnement dans `mcp.json` | À confirmer avec IBM |
| Valeurs de `wire_api` acceptées par Codex et compatibilité avec votre LLM | Seul `responses` documenté |
| Exemple Agents SDK | Non vérifié dans la doc officielle |
| Limitation de débit native de la Web API SonarQube | Non trouvée dans la doc 2026.5 |
| Date d'apparition du MCP intégré | Une note Sonar cite 2026.1, la doc d'installation exige 2026.3 ; sans effet pour vous en 2026.5 |

## Sources

Consultées le 5 décembre 2026.

**SonarSource**

- [SonarQube MCP Server : About](https://docs.sonarsource.com/sonarqube-mcp-server/about-the-mcp-server.md)
- [Tools reference](https://docs.sonarsource.com/sonarqube-mcp-server/reference/tools)
- [Environment variables](https://docs.sonarsource.com/sonarqube-mcp-server/reference/environment-variables)
- [Self-hosted setup](https://docs.sonarsource.com/sonarqube-mcp-server/setup/self-hosted.md)
- [SonarQube Server-hosted setup](https://docs.sonarsource.com/sonarqube-mcp-server/setup/sonarqube-server-hosted.md)
- [Environment considerations (certificats, proxy)](https://docs.sonarsource.com/sonarqube-mcp-server/setup/environment-considerations.md)
- [SonarQube Server 2026.5 : Installing the database](https://docs.sonarsource.com/sonarqube-server/2026.5/server-installation/installing-the-database)
- [SonarQube Server 2026.5 : Enable AI CodeFix](https://docs.sonarsource.com/sonarqube-server/instance-administration/ai-features/enable-ai-codefix.md)
- [Annonce SonarQube Server 2026.5 LTA (communauté)](https://community.sonarsource.com/t/sonarqube-server-2026-5-lta/189075)
- [SonarQube MCP Server dans la doc 2026.1](https://docs.sonarsource.com/sonarqube-server/2026.1/ai-capabilities/sonarqube-mcp-server)

**IBM**

- [MCP in Bob](https://bob.ibm.com/docs/ide/configuration/mcp/mcp-in-bob)
- [Bob self-hosted : Supported models](https://bob.ibm.com/docs/ide/enterprise/on-premises/model-gateway/supported-models)
- [Annonce IBM Bob self-hosted (30 septembre 2026)](https://www.ibm.com/new/announcements/ibm-bob-expands-to-self-hosted-environments-for-sensitive-and-mission-critical-enterprise-software)

**OpenAI**

- [Codex : Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp.md?surface=cli)
- [Codex : Advanced configuration](https://learn.chatgpt.com/docs/config-file/config-advanced.md)
- [Codex : Environment variables](https://learn.chatgpt.com/docs/config-file/environment-variables.md)
- [API : MCP servers (Responses)](https://developers.openai.com/api/docs/guides/tools-connectors-mcp.md)
- [API : Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels.md)
- [ChatGPT Developer mode](https://developers.openai.com/api/docs/guides/developer-mode.md)

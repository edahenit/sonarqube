# Plan de migration SonarQube Data Center : VMs vers OpenShift

6 décembre 2026 · EDENE

## Synthèse

**La migration est un redéploiement, pas une copie : on arrête le cluster sur VMs et on démarre le chart Helm `sonarqube-dce` 2026.5 sur la même base Oracle, avec la même URL JDBC. Les index Elasticsearch sont reconstruits à partir de la base.** Durée estimée : 10 à 12 semaines de projet, pour une interruption de service d'un week-end.

Principes à respecter, tirés du [guide de migration ZIP de Sonar](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/maintenance/zip-migration-guide) :

- **Même version exacte** : déployer la version du chart qui correspond au patch 2026.5 en production. Ne jamais combiner la migration avec une montée de version.
- **Même URL JDBC** : l'identifiant du serveur (Server ID) est calculé à partir de la base et de l'URL JDBC. Une URL différente réinitialise le Server ID et invalide la licence Data Center.
- **Mêmes secrets** : clé de chiffrement `sonar-secret.txt` (si des paramètres sont chiffrés) et secret JWT `sonar.auth.jwtBase64Hs256Secret`.
- **Pas de copie des données** : ne pas copier `data/`, `logs/` ni `temp/`. Les nœuds search démarrent vides et réindexent.
- **Pas de cohabitation** : arrêter les 5 nœuds VM avant de démarrer les pods ; ne jamais mélanger nœuds ZIP et nœuds conteneurs.

Pourquoi migrer : l'installation ZIP est dépréciée en 2026.5 et sera retirée dans une version future. Le chart apporte aussi le déploiement intégré du MCP (`mcp.enabled`) et des fonctions agentiques.

### Hypothèses

| Élément | Hypothèse |
| --- | --- |
| Version cible | Chart `sonarqube-dce` 2026.5.x correspondant au patch en production (2026.5.1008 visible sur Artifact Hub le 6 décembre 2026) |
| OpenShift | Version 4.19 à 4.22 (plage supportée par le chart), cluster sans sortie Internet |
| Base | Oracle reste hors d'OpenShift, à la même adresse |
| Registre | Registre d'images interne (Quay, Nexus ou Artifactory) et dépôt de fichiers interne pour le pilote JDBC et les plugins |
| Exposition | Route OpenShift avec certificat de la CA interne ; le load balancer actuel pointe vers les routeurs OpenShift |

## Architecture cible sur OpenShift

La topologie ne change pas : 2 pods app et 3 pods search, plus le pod MCP. Apache disparaît au profit d'une Route, et Oracle reste hors du cluster.

![Architecture cible : OpenShift, Oracle externe](sonarqube-openshift-architecture.png)

```mermaid
flowchart TB
  U["Postes et CI"] --> LB["Load balancer existant"]
  REG["Registre interne\nimages, chart, pilote Oracle, plugins"]
  ORA[("Base Oracle\nhors OpenShift, même URL JDBC")]
  subgraph OCP["OpenShift 4.19 à 4.22, namespace sonarqube-dce"]
    R["Route TLS (CA interne), remplace Apache"]
    A1["Pod app 1\ndatacenter-app"]
    A2["Pod app 2\ndatacenter-app"]
    MCP["Pod MCP\nmcp.enabled, PVC /data"]
    S1["Pod search 1\nPVC RWO bloc SSD"]
    S2["Pod search 2\nPVC RWO bloc SSD"]
    S3["Pod search 3\nPVC RWO bloc SSD"]
  end
  LB --> R
  R --> A1
  R --> A2
  A1 --> MCP
  A2 --> MCP
  A1 --> S1 & S2 & S3
  A2 --> S1 & S2 & S3
  A1 -- JDBC --> ORA
  A2 -- JDBC --> ORA
  REG -.-> OCP
```

Les pods app sont les seuls à joindre Oracle ; les pods search ont chacun leur volume persistant. Images, chart, pilote Oracle et plugins viennent du registre interne, car le cluster n'a pas de sortie Internet. Les secrets (JDBC, JWT, clé de chiffrement, passcode, CA interne) sont des Secrets Kubernetes. Les nœuds workers qui portent les pods search doivent avoir `vm.max_map_count=524288` (profil Tuned ou MachineConfig).

## Prérequis et points bloquants

Trois points peuvent bloquer le projet : la version d'OpenShift, le réglage `vm.max_map_count` sur les nœuds qui portent les pods search, et la mise à disposition hors Internet du pilote Oracle, des images et des plugins.

| Sujet | Exigence | Action côté OpenShift | Source |
| --- | --- | --- | --- |
| Version OpenShift | 4.19 à 4.22 | Vérifier la version du cluster cible ; planifier une mise à jour sinon | [README du chart](https://github.com/SonarSource/helm-chart-sonarqube/blob/master/charts/sonarqube-dce/README.md) |
| Mode OpenShift | `OpenShift.enabled=true` ; `OpenShift.createSCC=false` (déprécié) | Namespace en SCC `restricted-v2` ; le chart y est compatible | README du chart |
| Réglages Elasticsearch | `vm.max_map_count` ≥ 524288, `fs.file-max` ≥ 131072, seccomp actif | En mode OpenShift, le conteneur d'init qui faisait `sysctl` est désactivé : l'administrateur OpenShift doit appliquer ces valeurs sur les nœuds (profil Tuned du Node Tuning Operator ou MachineConfig, à choisir par l'équipe OpenShift) | README du chart, [pré-installation Linux](https://docs.sonarsource.com/sonarqube-server/server-installation/pre-installation/linux) |
| Stockage search | Volume RWO par pod search, SSD local ou bloc ; pas de NFS, SMB ni NAS | StorageClass bloc performante ; taille à fixer selon le volume actuel de `data/es*` (défaut du chart : 5 Gi, trop faible) | [Server host requirements](https://docs.sonarsource.com/sonarqube-server/2026.5/server-installation/server-host-requirements) |
| Ressources | Défauts du chart : app 8192M, search 3072M de mémoire | Dimensionner comme les VMs actuelles : référence Sonar app 4 vCPU / 16 Go, search 8 vCPU / 32 Go dont 16 Go pour Elasticsearch | [Installation requirements](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/installation-requirements) |
| Répartition | 1 pod par nœud OpenShift ; PDB par défaut : search `minAvailable: 2`, app `minAvailable: 1` | `searchNodes.topologySpreadConstraints` pour répartir les 3 pods search sur 3 nœuds (et zones si possible) | README du chart |
| Images | Images `datacenter-app` et `datacenter-search` du patch exact | Les copier dans le registre interne ; surcharger `applicationNodes.image.repository` et `searchNodes.image.repository` | [Guide de migration ZIP](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/maintenance/zip-migration-guide) |
| Pilote Oracle | Pilote JDBC 23.7.0.25.01 ou plus, obligatoire sinon le pod ne démarre pas | Le chart le **télécharge** depuis `jdbcOverwrite.oracleJdbcDriver.url` : le déposer sur un dépôt HTTPS interne ; `netrcCreds` si authentification ; `caCerts` pour la CA interne | README du chart, [base de données 2026.5](https://docs.sonarsource.com/sonarqube-server/2026.5/server-installation/installing-the-database) |
| Plugins | Mêmes plugins et versions qu'aujourd'hui, sur les nœuds app uniquement | `applicationNodes.plugins.install` attend des URL : les héberger sur le dépôt interne | Guide de migration ZIP |
| Accès réseau à Oracle | Les pods app joignent Oracle par le **même nom d'hôte** que l'URL JDBC actuelle | Ouvrir le flux depuis les nœuds OpenShift (ou l'egress du namespace) vers Oracle ; vérifier la résolution DNS du nom utilisé dans l'URL | Guide de migration ZIP |
| Certificats internes | Confiance dans la CA interne pour le pilote, la base en TLS, le MCP | `caCerts.secret` ou `caCerts.configMap` | README du chart |
| Secrets | Secret JWT, passcode de supervision, mot de passe JDBC, clé de chiffrement | Secrets Kubernetes : `applicationNodes.existingJwtSecret`, `monitoringPasscodeSecretName`, `jdbcOverwrite.jdbcSecretName`, `sonarSecretKey` | README du chart |
| Exposition | Route avec TLS (`OpenShift.route.*`) | Certificat de la CA interne sur la Route ; le load balancer externe actuel pointe vers les routeurs ingress | README du chart |
| Outillage | Helm 3 ; ArgoCD « pas entièrement supporté ni validé » par Sonar | Déploiement par `helm upgrade --install` depuis un pipeline ; GitOps à éviter au début | [Before you start](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/on-kubernetes-or-openshift/before-you-start) |

**Point d'attention sur l'URL JDBC.** Si l'URL actuelle utilise `localhost` ou une adresse IP joignable seulement depuis les VMs, elle devra changer, et la licence sera invalidée. Il faut alors demander une nouvelle licence à Sonar **avant** la bascule. Vérifiez l'URL dès la phase de cadrage.

## Correspondance sonar.properties vers values.yaml

Chaque paramètre non par défaut des 5 fichiers `sonar.properties` actuels doit trouver sa place dans `values.yaml` ou dans un Secret. Les paramètres de topologie du cluster disparaissent : le chart les génère.

| Paramètre actuel (VM) | Sur OpenShift | Remarque |
| --- | --- | --- |
| `sonar.jdbc.url` | `jdbcOverwrite.jdbcUrl` | **Strictement identique** à l'URL actuelle |
| `sonar.jdbc.username` | `jdbcOverwrite.jdbcUsername` | |
| `sonar.jdbc.password` | Secret + `jdbcOverwrite.jdbcSecretName` / `jdbcSecretPasswordKey` | Ne pas utiliser `jdbcPassword` (déprécié) |
| Pilote Oracle dans `extensions/jdbc-driver/oracle/` | `jdbcOverwrite.oracleJdbcDriver.url` | URL interne du JAR 23.7.0.25.01 ou plus |
| `sonar.auth.jwtBase64Hs256Secret` | Secret + `applicationNodes.existingJwtSecret` | Même valeur pour que les sessions restent valides |
| `sonar-secret.txt` (`sonar.secretKeyPath`) | Secret + `sonarSecretKey` | Obligatoire si des valeurs sont chiffrées (`{aes-gcm}...`) |
| `sonar.web.systemPasscode` | `monitoringPasscode` ou `monitoringPasscodeSecretName` | Obligatoire : utilisé par les sondes |
| Plugins dans `extensions/plugins/` | `applicationNodes.plugins.install` | Liste d'URL internes |
| `sonar.cluster.*` (hosts, ports, type, es.hosts) | Généré par le chart | Ne pas reprendre |
| `sonar.search.javaOpts` | `searchNodes.env` : `SONAR_SEARCH_JAVAOPTS` | Nom de variable déduit de la convention `SONAR_*` : **à vérifier** |
| `sonar.web.javaOpts`, `sonar.ce.javaOpts` | `applicationNodes.sonarProperties` ou variables `SONAR_WEB_JAVAOPTS`, `SONAR_CE_JAVAOPTS` | `jvmOpts` / `jvmCeOpts` sont dépréciés |
| `sonar.cluster.search.password`, TLS Elasticsearch | `searchNodes.searchAuthentication.*`, `nodeEncryption.enabled` | Nouveau magasin PKCS#12 `elastic-stack-ca.p12` |
| `sonar.path.data`, `sonar.path.logs` | Volumes persistants du chart | `searchNodes.persistence.*` ; logs vers la collecte OpenShift |
| Autres propriétés (LDAP, SAML, proxy, logs) | `applicationNodes.sonarProperties` ou `sonarSecretProperties` | Mots de passe dans `sonarSecretProperties` |
| `sonar.mcp.*` (option C de l'étude MCP) | `mcp.enabled=true`, `mcp.tls.*`, `caCerts` | Le chart crée le pod MCP et le relie aux nœuds app |
| Apache sur les nœuds app | Route OpenShift (`OpenShift.route.*`) | Apache disparaît ; la Route termine TLS |

### Exemple de values.yaml (à compléter)

```yaml
# values-prod.yaml - sonarqube-dce 2026.5.x sur OpenShift, sans sortie Internet
OpenShift:
  enabled: true
  createSCC: false
  route:
    enabled: true
    host: sonarqube.interne.example          # même nom qu'aujourd'hui
    tls:
      termination: reencrypt                 # ou edge : à choisir avec l'équipe OpenShift

initSysctl:
  enabled: false                             # réglages faits sur les nœuds par l'admin OpenShift
initFs:
  enabled: false

monitoringPasscodeSecretName: sonarqube-monitoring
monitoringPasscodeSecretKey: passcode
sonarSecretKey: sonarqube-encryption-key     # contenu de sonar-secret.txt

caCerts:
  enabled: true
  secret: ca-interne

jdbcOverwrite:
  jdbcUrl: "jdbc:oracle:thin:@//oracle-sonar.interne.example:1521/SONARPDB"  # COPIE EXACTE de l'URL actuelle
  jdbcUsername: sonarqube
  jdbcSecretName: sonarqube-jdbc
  jdbcSecretPasswordKey: password
  oracleJdbcDriver:
    url: https://artefacts.interne.example/oracle/ojdbc11-23.7.0.25.01.jar

applicationNodes:
  replicaCount: 2
  image:
    repository: registry.interne.example/sonarsource/sonarqube   # tag datacenter-app du patch exact : à vérifier
  existingJwtSecret: sonarqube-jwt
  resources:
    requests: { cpu: "2", memory: 16Gi }
    limits:   { cpu: "4", memory: 16Gi }
  plugins:
    install: []                              # URL internes des plugins actuels
  sonarProperties: {}                        # propriétés non par défaut reprises des VMs

searchNodes:
  replicaCount: 3
  image:
    repository: registry.interne.example/sonarsource/sonarqube   # tag datacenter-search : à vérifier
  resources:
    requests: { cpu: "4", memory: 32Gi }
    limits:   { cpu: "8", memory: 32Gi }
  env:
    - name: SONAR_SEARCH_JAVAOPTS            # à vérifier
      value: "-Xms16g -Xmx16g"
  persistence:
    enabled: true
    storageClass: <storageclass-bloc-ssd>
    size: <2 à 3 fois la taille actuelle de data/es*>

mcp:
  enabled: true
  image:
    repository: registry.interne.example/sonarsource/sonarqube-mcp
    tag: "2026.5.1"                          # défaut du chart ; aligner sur le patch
```

Les tailles de ressources reprennent la référence Sonar ; elles sont à aligner sur les VMs actuelles. Les noms exacts des dépôts et tags d'images Data Center sont à vérifier dans le `values.yaml` du chart 2026.5.x retenu.

## Plan par phases, bascule et retour arrière

Le projet dure environ 10 à 12 semaines. La seule interruption de service est la bascule, prévue sur un week-end. Les durées sont des estimations à ajuster avec vos équipes.

| Phase | Durée | Contenu | Critère de sortie |
| --- | --- | --- | --- |
| 0. Cadrage | 2 semaines | Inventaire des 5 `sonar.properties`, des plugins, du patch 2026.5 exact, de la taille des index `data/es*` ; vérification de l'URL JDBC ; décision Route et load balancer ; validation de la licence avec Sonar | Inventaire complet ; URL JDBC conservable ou nouvelle licence demandée |
| 1. Plateforme OpenShift | 3 semaines | Namespace ; réglages `vm.max_map_count` et `fs.file-max` sur les nœuds ; StorageClass bloc SSD ; images et chart dans le registre interne ; pilote Oracle et plugins sur le dépôt interne ; Secrets ; flux réseau vers Oracle | Un pod de test joint Oracle par le nom de l'URL JDBC ; réglages vérifiés sur les nœuds |
| 2. Recette | 3 semaines | Déploiement sur une copie de la base de production ; mesure de la durée de réindexation ; tests fonctionnels, analyse CI, LDAP ou SAML, MCP ; test de charge ; test de perte d'un pod | Réindexation mesurée ; tous les tests verts |
| 3. Répétition générale | 1 semaine | Déroulé complet du runbook de bascule et du retour arrière, chronométrés | Bascule et retour arrière tenus dans la fenêtre prévue |
| 4. Bascule production | 1 week-end | Runbook ci-dessous | Service rouvert, contrôles verts |
| 5. Stabilisation | 2 à 4 semaines | Surveillance renforcée ; VMs arrêtées mais conservées ; puis décommissionnement | Aucun incident bloquant pendant 2 semaines |

En recette, la base copiée a une autre URL JDBC : le Server ID sera différent et une licence de recette sera nécessaire. Les conditions sont à confirmer avec Sonar.

### Runbook de bascule

1. **J-7** : gel des changements de configuration et de plugins ; test de restauration de la sauvegarde Oracle.
2. **J, H0** : annonce de maintenance ; page de maintenance sur le load balancer ; suspension des analyses CI.
3. Arrêter les 2 nœuds app, puis les 3 nœuds search ; désactiver leurs services pour qu'ils ne redémarrent pas.
4. Sauvegarde complète d'Oracle : c'est le point de retour arrière.
5. Déployer le chart à la version exacte :

   ```bash
   helm upgrade --install sonarqube sonarqube/sonarqube-dce \
     -n sonarqube-dce --version <version-exacte-2026.5.x> \
     -f values-prod.yaml
   ```

6. Suivre les journaux jusqu'au message « SonarQube is operational ». **Si SonarQube demande une migration de base, arrêter tout** : la version de l'image est mauvaise.
7. Vérifier : santé du cluster `GREEN`, 5 nœuds visibles dans **Administration > System**, Server ID identique à celui des VMs, licence valide.
8. Attendre la fin de la réindexation (durée mesurée en recette) ; vérifier projets, issues et statuts.
9. Tests de recette rapides : connexion des utilisateurs, plugins présents, une analyse CI, un appel MCP.
10. Pointer le load balancer ou le DNS vers la Route OpenShift ; lever la maintenance ; rouvrir le CI.

### Retour arrière

Possible tant que la version n'a pas changé :

1. `helm uninstall sonarqube -n sonarqube-dce`.
2. Sur chacune des 3 VMs search, supprimer `data/es*` pour forcer la réindexation.
3. Démarrer les 3 nœuds search, puis les 2 nœuds app.
4. Remettre le load balancer sur les nœuds app VM.
5. Si la base est endommagée, restaurer la sauvegarde de l'étape 4 avant de redémarrer.

Proposition de règle de décision : si l'étape 7 n'est pas validée 4 heures après H0, déclencher le retour arrière.

## Risques et mesures

| Risque | Probabilité | Impact | Mesure |
| --- | --- | --- | --- |
| URL JDBC modifiée, licence invalidée | Moyenne | Bloquant | Vérifier l'URL dès le cadrage ; nouvelle licence demandée à l'avance si elle doit changer |
| Mauvaise version d'image, migration de base déclenchée | Faible | Élevé (retour arrière impossible sans restauration) | Version exacte figée dans le pipeline ; arrêt immédiat si SonarQube demande une migration |
| `vm.max_map_count` non appliqué sur un nœud | Moyenne | Pod search en échec | Pods search limités par `nodeSelector` aux nœuds réglés ; contrôle en phase 1 |
| Réindexation plus longue que la fenêtre | Moyenne | Service dégradé (résultats incomplets) | Durée mesurée en recette ; fenêtre dimensionnée en conséquence |
| Pilote Oracle ou plugins non téléchargeables | Moyenne | Pods app en échec | Dépôt interne HTTPS testé en phase 1 ; `caCerts` pour la CA interne |
| Stockage trop lent ou réseau (NFS) | Faible | Lenteurs, crash Elasticsearch | StorageClass bloc SSD ; NFS exclu |
| Latence accrue entre pods et Oracle | Moyenne | Lenteurs | Mesure en recette ; Oracle dans le même site que les nœuds OpenShift |
| Paramètre oublié (LDAP, SAML, proxy) | Moyenne | Fonction manquante | Inventaire ligne à ligne des 5 fichiers ; tests de recette |
| Compétences OpenShift et Helm insuffisantes | Moyenne | Exploitation fragile | Formation ; runbooks d'exploitation ; support de l'équipe OpenShift |
| Fin du support ZIP avant la fin du projet | Faible | Montées de version bloquées | Lancer le projet avant la prochaine LTA |

## Annexe : cluster actuel sur VMs (référence)

Recommandations Sonar 2026.5 pour le cluster Data Center, utiles pour dimensionner les pods à l'identique et pour exploiter les VMs jusqu'à la bascule.

| Élément | Recommandation Sonar |
| --- | --- |
| Nombre de serveurs | 5 au minimum (2 nœuds app + 3 nœuds search), un nœud par machine |
| Nœud app | 4 vCPU, 16 Go de RAM (minimum validé pour une base de 200 millions d'issues) |
| Nœud search | 8 vCPU, 32 Go de RAM, dont 16 Go pour Elasticsearch |
| Disque | SSD local, au moins 10 % d'espace libre ; pas de NFS, SMB ni NAS |
| Java | 21 ou 25 |
| Réglages Linux | `vm.max_map_count=524288`, `fs.file-max=131072`, `LimitNOFILE=131072`, `LimitNPROC=8192`, seccomp actif |
| Load balancer | Pas de sessions persistantes (JWT) ; même `sonar.auth.jwtBase64Hs256Secret` sur les 2 nœuds app ; contrôle de santé des nœuds |
| Flux réseau | LB → app 9000 ; app → search 9001 ; search ↔ search 9002 ; app ↔ app 9003 ; app → Oracle (les nœuds search n'accèdent pas à la base) |

Exemple de `sonar.properties` pour un nœud search (à répéter sur les 3 nœuds, en adaptant `IP_SEARCHn` et le nom du nœud) :

```properties
sonar.cluster.enabled=true
sonar.cluster.node.type=search
sonar.cluster.name=sonarqube-dce
sonar.cluster.node.name=sonarqube-search-1
sonar.cluster.node.search.host=IP_SEARCH1
sonar.cluster.node.search.port=9001
sonar.cluster.node.es.host=IP_SEARCH1
sonar.cluster.node.es.port=9002
sonar.cluster.es.hosts=IP_SEARCH1:9002,IP_SEARCH2:9002,IP_SEARCH3:9002
sonar.path.data=/var/sonarqube/data
sonar.path.logs=/var/sonarqube/logs
# Mémoire Elasticsearch : référence Sonar 16 Go sur une VM de 32 Go (à vérifier)
#sonar.search.javaOpts=-Xms16g -Xmx16g -XX:+HeapDumpOnOutOfMemoryError
# Aucun paramètre sonar.jdbc.* sur les nœuds search
```

## Questions ouvertes

1. Quelle version d'OpenShift est disponible, et l'équipe OpenShift peut-elle appliquer `vm.max_map_count=524288` sur des nœuds dédiés ?
2. Quelle est l'URL JDBC actuelle exacte, et le nom d'hôte Oracle est-il résolu depuis OpenShift ?
3. Quel patch 2026.5 tourne en production ?
4. Quelle StorageClass bloc SSD est disponible, et quelle est la taille actuelle des index `data/es*` ?
5. Quels plugins tiers sont installés ?
6. Des propriétés sont-elles chiffrées avec `sonar-secret.txt` ?
7. Le load balancer actuel restera-t-il devant OpenShift, ou la Route sera-t-elle exposée directement ?
8. Une licence de recette Sonar est-elle disponible ?

## Sources

Consultées le 6 décembre 2026.

- [Guide de migration ZIP (SonarQube Server 2026.5)](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/maintenance/zip-migration-guide)
- [Kubernetes et OpenShift : Before you start (2026.5)](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/on-kubernetes-or-openshift/before-you-start)
- [README du chart sonarqube-dce](https://github.com/SonarSource/helm-chart-sonarqube/blob/master/charts/sonarqube-dce/README.md)
- [sonarqube-dce sur Artifact Hub](https://artifacthub.io/packages/helm/sonarqube/sonarqube-dce)
- [Data Center : Installation requirements (2026.5)](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/installation-requirements)
- [Data Center : Network rules (2026.5)](https://docs.sonarsource.com/sonarqube-server/server-installation/data-center-edition/network-security/network-rules)
- [Data Center : propriétés spécifiques (2026.5)](https://docs.sonarsource.com/sonarqube-server/server-installation/system-properties/dce-specific)
- [Server host requirements (2026.5)](https://docs.sonarsource.com/sonarqube-server/2026.5/server-installation/server-host-requirements)
- [Pré-installation Linux (2026.5)](https://docs.sonarsource.com/sonarqube-server/server-installation/pre-installation/linux)
- [Installing the database (2026.5)](https://docs.sonarsource.com/sonarqube-server/2026.5/server-installation/installing-the-database)

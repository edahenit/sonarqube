# SonarQube IA : nouveautés et plan de test

**Note de cadrage — 2 novembre 2026**  
**Existant confirmé :** SonarQube Server **2026.1.2**, Artifactory et Xray déjà déployés. GitLab et runners internes constituent le contexte d’intégration. L’édition SonarQube, les licences, les versions JFrog/GitLab, les langages et les ressources GPU restent **à renseigner**.

## Orientation proposée

Conserver la production 2026.1.2 et créer une instance de qualification sur **2026.5 LTA**, avec le correctif validé le plus récent : la page de téléchargement consultée affiche **2026.5.3 LTA**. L’objectif du premier PoC est **AI CodeFix avec un LLM réellement auto-hébergé**, puis la vérification du code généré avec les profils et Quality Gates adaptés. Ne pas commencer par les agents autonomes.[^1][^2]

**Point de version important :** la documentation 2026.1 décrit les suggestions via Sonar ou Azure OpenAI ; le fournisseur générique **Custom**, pour une passerelle compatible OpenAI interne, est explicitement documenté en 2026.2. La mention « Bring Your Own Model » ne prouve donc pas qu’Ollama ou vLLM soient nativement pris en charge sur l’instance 2026.1.2. Aucun backport de ce support dans le correctif 2026.1.2 n’a été établi par cette étude.[^3][^2][^4]

## Nouveautés à étudier

Le tableau distingue les fonctionnalités **qui appellent un LLM** de celles **qui analysent du code généré par IA**. Les versions d’introduction ci-dessous proviennent des notes officielles entre les LTA 2026.1 et 2026.5.[^2]

| Fonctionnalité | Version et conditions | Apport | Priorité du PoC |
|---|---|---|---|
| **AI Code Assurance** | Déjà présent dans la famille 2026.1, dès Developer ; édition installée à vérifier | Gouvernance des projets contenant du code IA, profils et Quality Gate qualifié ; pas de LLM de génération nécessaire | Haute : établir le contrôle existant |
| **AI CodeFix model-agnostic** | **2026.2**, Enterprise ou Data Center | Générer une correction sur une issue éligible via un fournisseur Custom et une API compatible OpenAI | **Priorité 1 : tester le LLM interne** |
| **MCP hébergé par SonarQube** | **2026.3** | Exposer le contexte et les résultats Sonar à un agent de développement via `/mcp` ; ce n’est pas un moteur LLM | Optionnel, après CodeFix |
| **Profil Sonar agentic AI** | **2026.3**, Java, JavaScript/TypeScript et Python | Ensemble de règles adapté aux défauts du code produit par des agents ; pas d’appel LLM pour appliquer ces règles | **Priorité 2**, selon les langages |
| **Gate Sonar way for agentic AI** | **2026.4** | Renforcer les contrôles sur le nouveau code ; succède à Sonar way for AI Code | **Priorité 2**, sur projet pilote |
| **Sonar Vortex** | **2026.5**, Enterprise/Data Center, abonnement dédié pour l’usage par les agents des développeurs | Fournir du contexte et une vérification rapprochée à un agent de codage | Étude complémentaire |
| **Remediation Agent** | **2026.5**, Enterprise/Data Center, abonnement supplémentaire | Produire des corrections et ouvrir une merge request, sans la fusionner | Différer tant que le modèle interne n’est pas supporté |
| **Hunter Agent** | **2026.5**, Enterprise/Data Center, souscription et déploiement spécifiques | Rechercher notamment des défauts d’autorisation et de logique métier | Veille, hors premier PoC |
| **Registre LLM et administration IA** | **2026.5** | Centraliser la configuration des fournisseurs utilisés par les agents | À qualifier si les agents sont retenus |

Sources officielles : [éditions 2026.1](https://docs.sonarsource.com/sonarqube-server/2026.1/discovering/sonarqube-server-editions), [notes LTA](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/lta-to-lta-release-notes) et [activation CodeFix](https://docs.sonarsource.com/sonarqube-server/2026.3/instance-administration/ai-features/enable-ai-codefix).[^5][^2]

**Deux réserves :** la condition de risques de dépendances du nouveau gate nécessite SonarQube Advanced Security ; elle est ignorée sans cet abonnement. Xray reste un contrôle indépendant et ne remplit pas automatiquement cette condition Sonar.[^6]

Le déploiement local d’un agent ne garantit pas que son modèle soit local : le communiqué officiel 2026.5 indique encore un support open-weight « à venir » pour les capacités agentiques. Cette restriction ne doit pas être étendue à CodeFix Custom, dont le branchement à une inférence interne est documenté.[^7][^5]

## Architecture du pilote

**Proposition :** réutiliser GitLab, les runners, Artifactory et Xray existants ; ajouter seulement SonarQube de qualification et un service d’inférence interne. Une VM GPU peut suffire au cadrage initial, sous réserve du modèle et de la charge ; Kubernetes n’est pas imposé par ce plan.

```mermaid
flowchart LR
  DEV[Développeur et IDE] --> GL[GitLab interne]
  GL --> RUN[Runners existants]
  RUN --> SQ[SonarQube qualification 2026.5 LTA]
  DEV -->|Demander et relire CodeFix| SQ
  SQ -->|HTTPS - API /v1| GW[Endpoint IA interne authentifié]
  GW --> LLM[Ollama ou vLLM - modèle local]
  RUN --> ART[Artifactory existant - staging]
  ART --> XR[Xray existant]
  XR -->|Résultat des politiques| RUN
  RUN -->|Promotion après validation| REL[Artifactory - release]
```

Ollama ou vLLM fournit l’inférence ; une passerelle LiteLLM est facultative si un besoin de routage ou de gouvernance le justifie. Ces solutions sont citées comme exemples dans la documentation CodeFix ; leur nom ne garantit pas la compatibilité de tous les modèles et paramètres.[^5]

**Exigences de sécurité proposées :** endpoint interne HTTPS authentifié, CA approuvée par SonarQube, aucun fallback public, secrets hors Git, absence de prompts/code dans les journaux par défaut et revue humaine obligatoire. Commencer avec un code pilote non sensible.

## Prérequis de qualification

| Vérification | Résultat attendu |
|---|---|
| Édition et licence | Enterprise/Data Center pour CodeFix ; sinon décision commerciale avant le PoC natif |
| Instance de qualification | Base et URL distinctes de production, licence de test validée avec l’éditeur |
| Projets pilotes | Un ou deux projets représentatifs, langages identifiés, tests reproductibles |
| Modèle | Licence, révision, quantification et ressources documentées ; pas de choix GPU arbitraire |
| Réseau | Flux SonarQube → LLM, runner → services et intégration GitLab identifiés |
| JFrog | Build Info, indexation, Watch et politiques réellement appliqués |

Le passage **2026.1 LTA → 2026.5 LTA** est documenté comme direct, mais ce n’est pas une validation automatique de l’installation actuelle. Vérifier notamment PostgreSQL **15 minimum**, la réindexation liée à Elasticsearch 9, les exigences des scanners et les changements des intégrations/webhooks.[^2]

**Ne jamais connecter deux instances à la même base.** Si la qualification part d’une sauvegarde, isoler la copie et neutraliser notifications, webhooks et automatisations avant démarrage. Prévoir sauvegarde et restauration ; ne pas assimiler le retour arrière à un simple remplacement du binaire.

## Plan d’expérimentation

Les durées suivantes sont des **estimations de cadrage**, pas des engagements éditeur ; elles excluent achat de GPU, obtention de licences et migration préalable de base.

| Phase | Travaux | Preuve et sortie attendues | Charge indicative |
|---|---|---|---|
| **1 — État initial** | Relever versions/licences ; choisir les projets ; enregistrer tests, issues et gate de référence sur 2026.1.2 | Fiche d’inventaire et baseline | 0,5 à 1 jour |
| **2 — Qualification récente** | Installer ou migrer une copie isolée vers 2026.5.3 ; vérifier base, plugins, scanners et intégration GitLab | Analyse et décoration MR fonctionnelles, production inchangée | 1 à 2 jours |
| **3 — Inférence interne** | Déployer un modèle fixe ; configurer TLS/authentification ; tester depuis le réseau SonarQube | Réponse API, mesures mémoire/latence, absence de backend externe | 1 à 2 jours |
| **4 — CodeFix** | Configurer Custom sur les seuls projets pilotes ; produire des corrections depuis l’UI puis un IDE connecté | Diff relu, compilation, tests et réanalyse | 1 à 2 jours |
| **5 — Standards IA et CI** | Comparer profil actuel/profil agentic ; tester le gate ; conserver le contrôle Xray avant promotion | Cas volontairement bloqués par Sonar et par Xray, séparément | 1 jour |
| **6 — Robustesse et décision** | Tester charge, panne LLM, secrets, logs et sorties Internet ; analyser les résultats | Procès-verbal Go/No-Go et recommandations | 1 jour |

### Configuration CodeFix

Sur la version récente de qualification, ouvrir **Administration > Configuration > General settings > AI CodeFix**, activer la fonction et renseigner :[^5]

| Champ | Configuration du pilote |
|---|---|
| Provider | `Custom` |
| Endpoint | `https://llm.intra.example/v1` — exemple à remplacer |
| Model ID | Identifiant exact du modèle réellement servi |
| Header name | `Authorization`, si la passerelle utilise ce mécanisme |
| Value | `Bearer <secret>` injecté dans la configuration autorisée |
| Périmètre | `Only selected projects` |

Utiliser la base compatible OpenAI **`/v1`**, pas l’API native Ollama `/api`. Un test simple de l’API ne suffit pas : valider une génération réellement déclenchée depuis une issue Sonar éligible.[^5]

### Parcours de bout en bout

1. Créer une branche sur un projet pilote avec une issue éligible connue.
2. Exécuter tests et analyse Sonar pour enregistrer l’état initial.
3. Demander un CodeFix, examiner puis appliquer ou refuser le diff.
4. Ajouter un test de non-régression et pousser une nouvelle révision.
5. Relancer tests, analyse Sonar et attente du Quality Gate.
6. Publier le build en staging avec ses informations de dépendances, puis l’évaluer avec Xray.
7. Faire approuver la MR et ne promouvoir que le build validé.

Ce parcours est une **proposition d’orchestration** : CodeFix ne doit pas être présenté comme un bot natif ouvrant des MR. L’ouverture de MR relève du Remediation Agent, capacité distincte.[^2]

## Tests et critères d’acceptation

| Test | Critère proposé |
|---|---|
| Transport et authentification | CA valide ; appel sans jeton rejeté si authentification configurée ; appel autorisé accepté |
| Génération | Suggestion exploitable sur une issue éligible ; résultat relu |
| Correction | Issue ciblée résolue après réanalyse, tests réussis, aucune régression introduite par le patch |
| IDE connecté | Génération, application et refus testés par un développeur |
| Quality Gate | Une violation contrôlée bloque effectivement le pipeline |
| Xray | Une violation de politique de test bloque la livraison, même si Sonar passe |
| Confidentialité | Aucun appel IA externe ni code dans les logs du parcours testé |
| Hors ligne | Génération réussie après blocage Internet et redémarrage de l’inférence préapprovisionnée |
| Panne ou saturation | Erreur contrôlée ; aucun fallback public ; production Sonar inchangée |
| Promotion | Build validé conservé ; pas de reconstruction après validation |

CodeFix avec endpoint interne est documenté pour fonctionner sans Internet sortant dans les versions récentes. Le test hors ligne doit néanmoins couvrir aussi les poids du modèle, images, licences, dépendances et mises à jour Xray : l’absence d’Internet pour CodeFix ne rend pas toute la plateforme automatiquement air-gapped.[^5]

Pour comparer les modèles, utiliser par exemple **20 à 30 issues** représentatives — taille de corpus proposée, non minimum éditeur. Mesurer taux de génération exploitable, correction après réanalyse, régressions, acceptation développeur, latence médiane/p95 et consommation GPU. Fixer le budget de latence avant mesure ; ne pas inventer de seuil de qualité garanti.

## Décisions à l’issue du PoC

| Décision | Conditions |
|---|---|
| **Go limité** | Confinement démontré sur le périmètre testé, corrections utiles, CI bloquante, exploitation et licence validées |
| **Poursuite technique** | Qualité ou temps de réponse insuffisants : ajuster modèle, contexte et concurrence puis retester |
| **No-Go** | Fuite, fallback externe, droits excessifs, absence de licence requise ou régressions non maîtrisées |
| **Étude agents séparée** | Obtenir la liste des modèles supportés et confirmer le LLM local avant Vortex/Remediation/Hunter |

**Livrables attendus :** inventaire, matrice de compatibilité, configuration sans secrets, résultats des tests, mesures et procès-verbal de décision. Les tests de ce document sont proposés ; aucun résultat n’est présenté comme déjà exécuté.

---

## References

1. [Download & Install SonarQube](https://www.sonarsource.com/products/sonarqube/downloads/) - 2026.5.3 LTA | September. Developer edition. Essential capabilities for small teams & businesses. Tr...

2. [LTA to LTA release notes | SonarQube Server](https://docs.sonarsource.com/sonarqube-server/server-update-and-maintenance/lta-to-lta-release-notes) - SonarQube Server LTA to LTA release notes cover all new features, update notes, deprecations and rem...

3. [Announcing SonarQube Server 2026.2 | Sonar](https://www.sonarsource.com/blog/announcing-sonarqube-server-2026-2/) - We also expanded coverage of AI generated autofixes for up to 70% of all types of issues found in Ja...

4. [Overview | SonarQube Server 2026.1 LTA - Sonar Documentation](https://docs.sonarsource.com/sonarqube-server/2026.1/ai-capabilities/overview) - In SonarQube Server Enterprise and Data Center editions, when an Instance Admin enables AI CodeFix f...

5. [Enable AI CodeFix | SonarQube Server 2026.3](https://docs.sonarsource.com/sonarqube-server/2026.3/instance-administration/ai-features/enable-ai-codefix) - * Configure a self‑hosted LLM gateway (for example, Ollama, LiteLLM, or vLLM).

6. [Quality gate for agentic AI | SonarQube Server 2026.4](https://docs.sonarsource.com/sonarqube-server/2026.4/quality-standards-administration/ai-code-assurance/quality-gate-for-agentic-ai) - The Sonar way for agentic AI quality gate is a built-in quality gate optimized for agent centric dev...

7. [Sonar Extends Agentic Code Governance and Verification ...](https://www.sonarsource.com/company/press-releases/sonarqube-server-2026-5-lta-release/) - With the 2026.5 LTA release, the full power of the SonarQube platform is available whether you want ...


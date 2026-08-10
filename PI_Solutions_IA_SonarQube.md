# PI — Solutions IA de SonarQube

## EPIC

**Nom :** Solutions IA de SonarQube

**Objectif :** Étudier, sécuriser et expérimenter les solutions IA de SonarQube afin de mieux contrôler le code généré par IA et d’accélérer la correction des problèmes de qualité et de sécurité.

**PI Objective :** Disposer, à la fin du PI, d’un périmètre pilote validé, d’une étude de faisabilité complète et d’une recommandation de déploiement des fonctionnalités IA de SonarQube.

## Backlog des user stories

| ID | User story | Description / valeur attendue | Critères d’acceptation | Priorité | Dépendances |
|---|---|---|---|---|---|
| US-01 | Cartographier les projets utilisant du code IA | En tant qu’équipe SonarQube, je veux identifier les projets utilisant du code généré par IA afin de définir le périmètre pilote. | La liste des projets candidats est établie ; les équipes concernées sont identifiées ; le périmètre pilote est validé. | Must have | Proxy DevOps, équipes projets |
| US-02 | Étudier les fonctionnalités IA de SonarQube | En tant qu’équipe SonarQube, je veux analyser AI Code Assurance, AI CodeFix, Remediation Agent et SonarQube MCP Server afin d’identifier les fonctionnalités pertinentes pour l’entreprise. | Une étude fonctionnelle est produite ; les cas d’usage, prérequis, limitations et éditions SonarQube compatibles sont documentés. | Must have | Documentation Sonar, licence SonarQube |
| US-03 | Définir la gouvernance du code généré par IA | En tant qu’équipe AppSec/DevSecOps, je veux définir les règles de gouvernance du code IA afin de maîtriser les risques de qualité, sécurité et conformité. | Les règles de revue, de test, d’ownership et de validation sont documentées et validées par les parties prenantes. | Must have | AppSec, Risk, Compliance |
| US-04 | Évaluer la Quality Gate pour le code IA | En tant qu’administrateur SonarQube, je veux évaluer la Quality Gate dédiée au code IA afin de vérifier son adéquation avec les standards internes. | La Quality Gate recommandée est testée sur des projets pilotes ; les écarts avec les Quality Gates actuelles sont documentés ; une recommandation est formulée. | Must have | US-01, US-02 |
| US-05 | Évaluer les Quality Profiles pour le code IA | En tant qu’équipe SonarQube, je veux analyser les règles et profils de qualité applicables au code IA afin de garantir un niveau de contrôle adapté. | Les règles prioritaires sont identifiées ; les impacts sur les analyses sont mesurés ; la stratégie d’affectation des profils est définie. | Should have | US-02, référents qualité |
| US-06 | Choisir le fournisseur LLM d’AI CodeFix | En tant qu’équipe sécurité et architecture, je veux comparer les options de fournisseur LLM afin de retenir une solution conforme aux exigences internes. | Les options Sonar, Azure OpenAI ou service LLM interne sont comparées ; les flux de données, coûts, risques et contraintes de résidence sont documentés ; une décision est validée. | Must have | Sécurité, Architecture, DPO |
| US-07 | Réaliser l’étude technique d’activation d’AI CodeFix | En tant qu’administrateur SonarQube, je veux définir la configuration technique d’AI CodeFix afin de préparer son activation sur un périmètre restreint. | Les prérequis sont identifiés ; la configuration cible est documentée ; le mode « projets sélectionnés » est privilégié pour le pilote ; le plan de retour arrière est défini. | Must have | US-06, administrateurs SonarQube |
| US-08 | Réaliser un POC AI CodeFix | En tant que développeur d’un projet pilote, je veux utiliser AI CodeFix afin d’évaluer la pertinence des corrections générées par IA. | Le POC est réalisé sur des projets et langages représentatifs ; les suggestions sont évaluées ; les taux d’acceptation, de rejet et de correction manuelle sont mesurés ; un rapport est produit. | Must have | US-07, équipes pilotes |
| US-09 | Évaluer l’intégration IA dans les IDE | En tant que développeur, je veux utiliser les fonctionnalités IA SonarQube depuis mon IDE afin d’intégrer la détection et la correction dans mon workflow quotidien. | Les extensions IDE retenues sont testées ; le mode connecté à SonarQube est validé ; un guide d’utilisation est disponible ; les retours des développeurs sont collectés. | Should have | US-08, équipes IDE |
| US-10 | Étudier Remediation Agent et l’automatisation des PR | En tant qu’équipe DevSecOps, je veux étudier Remediation Agent afin d’évaluer l’automatisation de la correction et de la création de Pull Requests. | Le workflow cible est décrit ; les étapes détection, correction, analyse SonarQube et création de PR sont étudiées ; un prototype ou une démonstration est réalisé si la fonctionnalité est disponible dans le périmètre retenu. | Could have | CI/CD, GitHub, US-08 |
| US-11 | Sécuriser et préparer l’adoption des solutions IA | En tant qu’équipe SonarQube, je veux sécuriser les flux IA et préparer le support afin de permettre une adoption contrôlée par les équipes. | Les flux réseau et données sont cartographiés ; les règles proxy/firewall sont définies ; le modèle de support est documenté ; une FAQ et un support de formation sont disponibles. | Must have | Sécurité, Réseau, Support, US-06 |
| US-12 | Étudier et expérimenter SonarQube MCP Server | En tant que développeur utilisant un assistant IA compatible MCP, je veux connecter SonarQube MCP Server à mon IDE ou à mon agent afin d’interroger les analyses SonarQube en langage naturel et d’améliorer la qualité et la sécurité du code. | La compatibilité avec SonarQube Server/Cloud, l’IDE ou l’agent IA retenu est vérifiée ; le serveur MCP est déployé dans un environnement de test ; l’authentification et les droits sont configurés ; les cas d’usage suivants sont testés : analyse d’un snippet, recherche d’issues, consultation du statut de Quality Gate, récupération de métriques et consultation des règles ; les risques de sécurité sont documentés ; un bilan POC et une recommandation sont produits. | Must have | SonarQube API, token de service, IDE/agent compatible MCP, sécurité |

## Périmètre SonarQube MCP Server

Le SonarQube MCP Server est une brique d’intégration entre SonarQube et les assistants ou agents IA compatibles avec le Model Context Protocol. Le POC devra notamment évaluer l’analyse de snippets, la recherche d’issues, la consultation des Quality Gates et métriques, ainsi que l’accès aux règles SonarQube.

Le serveur MCP ne doit pas être considéré automatiquement comme un moteur de correction autonome : il fournit principalement le contexte et les outils SonarQube à l’agent IA. La génération et l’application éventuelle d’un correctif doivent rester soumises à la revue du développeur, aux contrôles CI/CD et à la Quality Gate.

## Découpage proposé dans le PI

| Itération | Objectif | User stories principales | Livrable |
|---|---|---|---|
| Itération 1 | Cadrer le périmètre et les fonctionnalités | US-01, US-02, US-03 | Périmètre projet, étude fonctionnelle et premières règles de gouvernance |
| Itération 2 | Étudier la qualité et l’architecture cible | US-04, US-05, US-06, US-07 | Recommandation Quality Gate/Profiles et choix du fournisseur LLM |
| Itération 3 | Réaliser les pilotes AI CodeFix et MCP | US-08, US-09, US-12 | Résultats des POC, tests IDE et intégration SonarQube MCP |
| Itération 4 | Évaluer l’automatisation et préparer la généralisation | US-10, US-11 et finalisation des actions précédentes | Dossier de décision, modèle de support et plan de déploiement |

## Definition of Done de l’EPIC

L’EPIC est considéré comme terminé lorsque :

- l’étude des solutions IA SonarQube est validée ;
- le périmètre des projets pilotes est identifié ;
- la Quality Gate et les Quality Profiles adaptés sont évalués ;
- AI CodeFix a été testé sur un périmètre contrôlé, si les prérequis sont disponibles ;
- SonarQube MCP Server a été installé ou évalué dans un environnement de test ;
- les principaux cas d’usage MCP et les contrôles de sécurité sont documentés ;
- les résultats des POC et les limites sont documentés ;
- les risques sécurité, réseau et conformité sont traités ;
- une recommandation de déploiement ou de non-déploiement est présentée ;
- le plan de généralisation et le modèle de support sont définis.

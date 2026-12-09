# Comparaison : SonarQube MCP Server et les autres serveurs MCP d'analyse de code

9 décembre 2026 · EDENE

Ce document complète l'étude [01-sonarqube-mcp-etude.md](./01-sonarqube-mcp-etude.md) et ne la répète pas : outils Sonar, déploiement sur le cluster Data Center, configuration Bob et Codex y sont déjà traités. Ici, on compare le SonarQube MCP Server aux autres solutions MCP d'analyse de code, en particulier celles de JetBrains (ReSharper, Rider, IntelliJ).

## Synthèse

**Verdict : le SonarQube MCP Server reste la brique principale. Le serveur MCP intégré aux IDE JetBrains (Rider pour .NET, IntelliJ pour Java) est un bon complément pour les développeurs qui utilisent déjà ces IDE, à condition de le brider. Les MCP de Snyk, Semgrep (plateforme), Checkmarx et Codacy sont écartés dans votre contexte**, car ils dépendent d'un service SaaS joignable depuis Internet.

- **« resharpr » = JetBrains ReSharper (interprétation retenue).** ReSharper, l'extension Visual Studio pour .NET, **n'a pas de serveur MCP officiel** en version 2026.2 : JetBrains y a choisi le protocole ACP (Agent Client Protocol) avec l'agent Junie, en préversion. Le serveur MCP officiel de JetBrains se trouve dans les IDE (Rider, qui embarque le moteur ReSharper, IntelliJ IDEA, etc.) depuis la version 2025.2. Il existe aussi un MCP communautaire, `resharper-cli-mcp`, qui pilote ReSharper en ligne de commande.
- **Les deux familles ne font pas le même travail.** Sonar MCP donne accès à la **vérité partagée côté serveur** (issues historisées, quality gate, hotspots, couverture issue du CI). Le MCP JetBrains donne accès à **l'analyse locale en temps réel** (inspections sur le code non commité) et à des **actions** dans l'IDE (refactoring, terminal, exécution). Ils se complètent ; aucun ne remplace l'autre.
- **Le MCP JetBrains a une surface d'attaque bien plus large** que Sonar MCP en lecture seule : il peut exécuter des commandes shell, lancer des configurations et interroger des bases de données. Il faut désactiver ces outils.

> Si « resharpr » désigne un autre produit (par exemple un outil interne), dites-le-moi : la suite de l'analyse JetBrains serait à revoir.

## 1. Ce que recouvre « ReSharper MCP »

| Produit | MCP officiel ? | Ce qui est exposé | Source |
| --- | --- | --- | --- |
| **ReSharper 2026.2** (extension Visual Studio) | **Non.** Agents pris en charge via ACP, avec Junie en préversion | Rien en MCP | [ReSharper 2026.2 release](https://blog.jetbrains.com/dotnet/2026/07/22/resharper-2026-2-release/), [What's new 2026.1](https://www.jetbrains.com/resharper/whatsnew/2026-1/) |
| **Rider 2026.2** (IDE .NET, moteur ReSharper) | **Oui**, plugin MCP Server intégré et activé par défaut depuis 2025.2 (à activer dans *Settings, Tools, MCP Server*) | Inspections, recherche, refactoring, build, exécution, terminal, VCS, bases de données | [Rider : MCP Server](https://www.jetbrains.com/help/rider/2026.2/mcp-server.html) |
| **IntelliJ IDEA et autres IDE JetBrains** | **Oui**, même plugin | Idem, inspections IntelliJ pour Java, Kotlin, etc. | [IntelliJ IDEA : MCP Server](https://jetbrains.com/help/idea/mcp-server.html) |
| **`resharper-cli-mcp`** (communautaire, auteur andypgray) | Non officiel, licence MIT, « not affiliated with or endorsed by JetBrains » | 3 outils : `resharper_inspect` (`jb inspectcode`), `resharper_cleanup` (`jb cleanupcode`, modifie les fichiers), `resharper_reset_cache` | [Glama : resharper-cli-mcp](https://glama.ai/mcp/servers/andypgray/resharper-cli-mcp) |
| **Qodana** (plateforme d'analyse JetBrains, équivalent le plus proche de SonarQube) | **Aucun MCP officiel trouvé** dans la documentation Qodana 2026.2 | n/a | [Qodana Self-Hosted](https://jetbrains.com/qodana/self-hosted) |

### Outils du MCP intégré à Rider et IntelliJ (2026.2)

| Catégorie | Outils | Risque |
| --- | --- | --- |
| Analyse | `get_file_problems`, `lint_files`, `analyze_calls`, `build_project`, `get_project_dependencies`, `get_project_modules` | Faible |
| Code insight, recherche | `get_symbol_info`, `search_file`, `search_regex`, `search_symbol`, `search_text`, `skill_search` | Faible |
| Fichiers | `read_file`, `list_directory_tree`, `get_all_open_file_paths`, `open_file_in_editor`, `create_new_file` | Moyen (écriture) |
| Modification | `apply_patch`, `reformat_file`, `rename_refactoring` | Moyen (écriture) |
| Exécution | `get_run_configurations`, `execute_run_configuration` | **Élevé** |
| Terminal | `execute_terminal_command` | **Élevé** (shell) |
| Base de données | `execute_sql_query`, `create_database_connection`, `preview_table_data`, etc. | **Élevé** |
| VCS | `get_repositories`, `git_status` | Faible |
| Universel | `execute_tool` (routeur) | Dépend des outils routés |

Garde-fous fournis : confirmation avant les commandes shell et les exécutions (sauf si le « Brave mode » est activé), case *Enabled* par outil, mode « router-only », transports stdio, SSE et HTTP Stream. Clients configurés automatiquement : Junie, VS Code, Claude Code, Codex, Air, GitHub Copilot CLI ; les autres (dont IBM Bob) par copie de la configuration ([source](https://www.jetbrains.com/help/rider/2026.2/mcp-server.html)).

## 2. Sonar MCP et MCP JetBrains : deux rôles différents

| Question posée par l'agent | Sonar MCP | MCP JetBrains (Rider, IntelliJ) |
| --- | --- | --- |
| « Mon code non commité a-t-il des problèmes ? » | Seulement via `analyze_file_list` (SonarQube for IDE, stdio) | **Oui**, `get_file_problems` en temps réel |
| « La quality gate de ma branche est-elle verte ? » | **Oui** | Non |
| « Quelles issues de sécurité restent ouvertes sur le projet ? » | **Oui**, historisées et partagées par toute l'équipe | Non (pas de notion d'issue partagée) |
| « Quels fichiers sont les moins couverts par les tests ? » | **Oui**, couverture remontée par le CI | Non |
| « Renomme ce symbole partout » | Non | **Oui**, `rename_refactoring` |
| « Lance les tests et corrige jusqu'à ce qu'ils passent » | Non | Oui, mais via des outils à risque (exécution, terminal) |
| Règles appliquées | Profils qualité centralisés, identiques au CI | Inspections de l'IDE, réglées par poste ou par projet ; **peuvent diverger de Sonar** |
| Fonctionne sans IDE ouvert (CI, agent serveur) | Oui | **Non** : l'IDE doit tourner sur le poste |

**Conséquence pratique** : la boucle la plus efficace combine les deux. L'agent corrige le code local avec les inspections de l'IDE, puis vérifie contre les règles Sonar (via `analyze_file_list` ou après le passage du CI) et contrôle la quality gate avant la PR. Pour limiter les divergences de règles, connectez SonarQube for IDE au serveur dans Rider et IntelliJ (mode connecté), afin que les règles Sonar s'affichent aussi dans l'IDE.

## 3. Panorama des autres serveurs MCP d'analyse

| Solution | Éditeur, statut | Où tourne le MCP | Ce qu'il analyse | Dépendance SaaS | Source |
| --- | --- | --- | --- | --- | --- |
| **SonarQube MCP Server** | SonarSource, officiel, Source-Available | Local (stdio) ou exposé par le cluster (`/mcp`) | Qualité, sécurité, couverture, duplications (données du serveur) | **Aucune** avec SonarQube Server | Étude 01 |
| **MCP JetBrains IDE** | JetBrains, officiel, intégré à l'IDE | Sur le poste, dans l'IDE | Inspections locales + actions IDE | Aucune pour le MCP (le LLM est choisi par le client) | [Rider](https://www.jetbrains.com/help/rider/2026.2/mcp-server.html) |
| **resharper-cli-mcp** | Communautaire (MIT) | Sur le poste (stdio), sans appel réseau | Inspections ReSharper (InspectCode) sur une solution .NET | Aucune | [Glama](https://glama.ai/mcp/servers/andypgray/resharper-cli-mcp) |
| **Snyk Studio MCP** | Snyk, officiel, Apache-2.0, v1.15.x (déc. 2026) | Sur le poste via `snyk mcp -t stdio` ; pas de MCP distant hébergé | SAST (Snyk Code), SCA, IaC, conteneurs, SBOM, secrets | **Oui** : compte Snyk et `snyk auth` obligatoires | [Getting started with Snyk Studio](https://docs.snyk.io/agent-security/agentic-security-with-snyk-studio/getting-started-with-snyk-studio.md), [studio-mcp](https://pkg.go.dev/github.com/snyk/studio-mcp) |
| **Semgrep MCP (AppSec Platform)** | Semgrep, officiel, **bêta** (annonce du 12 nov. 2026) | Endpoint distant HTTP, OAuth ou token | Findings, triage, autofix, scans, supply chain, règles | **Oui** : plan Teams ou Enterprise | [Blog Semgrep](https://semgrep.dev/blog/2026/semgrep-mcp-server) |
| **Semgrep MCP open source** (`semgrep/mcp`) | Semgrep, dépôt GitHub historique | Local (stdio, Docker) | Scan local avec le moteur Semgrep CE | Non pour le scan local | [GitHub semgrep/mcp](https://github.com/semgrep/mcp) |
| **Checkmarx MCP Server** | Checkmarx, officiel | **Distant** : `<URL Checkmarx One>/api/security-mcp/mcp` ; CLI locale pour scanner un dossier | SAST, SCA, IaC, secrets ; 19 outils (scans, findings, remédiation) | **Oui** : Checkmarx One ; remédiation sous licence Assist | [Checkmarx MCP Server](https://docs.checkmarx.com/en/34965-659697-mcp-server---interacting-with-checkmarx-one-via-ai-assistant.html) |
| **Codacy MCP Server** | Codacy, officiel, MIT | Sur le poste (`npx @codacy/codacy-mcp`) | 23 outils : issues, couverture, PR, SRM, analyse locale via Codacy CLI | **Oui** : token de compte Codacy | [README Codacy MCP](https://unpkg.com/@codacy/codacy-mcp@0.6.22/README.md) |

Remarque importante : un MCP « local » (Snyk, Codacy) peut quand même envoyer le code ou les métadonnées vers le cloud de l'éditeur. Le fait que le processus tourne sur le poste ne garantit pas que les données y restent.

## 4. Tableaux comparatifs

### 4.1 Couverture fonctionnelle

| Critère | Sonar MCP | JetBrains IDE MCP | resharper-cli-mcp | Snyk | Semgrep (plateforme) | Checkmarx | Codacy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Qualité de code (bugs, code smells) | ✅ | ✅ | ✅ (.NET seulement) | ❌ | ⚠️ partiel | ❌ | ✅ |
| SAST sécurité | ✅ | ⚠️ inspections génériques | ⚠️ | ✅ | ✅ | ✅ | ✅ |
| SCA (dépendances) | ⚠️ Advanced Security seulement | ❌ | ❌ | ✅ | ✅ | ✅ | ⚠️ |
| Secrets, IaC, conteneurs | ⚠️ secrets et IaC via règles Sonar | ❌ | ❌ | ✅ | ⚠️ | ✅ | ⚠️ |
| Quality gate, état partagé | ✅ | ❌ | ❌ | ❌ | ⚠️ politiques | ⚠️ | ✅ |
| Couverture de tests | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Analyse du code non commité | ⚠️ via SonarQube for IDE | ✅ | ✅ | ✅ | ❌ | ⚠️ CLI | ✅ |
| Actions dans l'IDE (refactoring, exécution) | ❌ | ✅ | ⚠️ cleanup | ❌ | ❌ | ❌ | ❌ |
| Correctif proposé par l'outil | ⚠️ AI CodeFix (hors MCP) | ❌ (le LLM corrige) | ⚠️ cleanup | ✅ | ✅ autofix | ✅ (licence Assist) | ⚠️ |

✅ couvert · ⚠️ partiel ou sous condition · ❌ non couvert. Les cases ⚠️ de Snyk, Semgrep, Checkmarx et Codacy reposent sur les descriptions des éditeurs, pas sur un test.

### 4.2 Sécurité

| Critère | Sonar MCP | JetBrains IDE MCP | resharper-cli-mcp | Snyk | Semgrep | Checkmarx | Codacy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Données hors de votre réseau (outil seul) | Non | Non | Non | **Oui** | **Oui** | **Oui** | **Oui** |
| Mode lecture seule | ✅ `SONARQUBE_READ_ONLY` | ⚠️ outil par outil | ❌ | ⚠️ profil `lite` | ✅ token read-only | ✅ pas d'action destructive, mais `triggerScan` et `createProject` | ⚠️ |
| Exécution de commandes sur le poste | Non | **Oui** (terminal, run configs) | Oui (`jb` uniquement) | Oui (Maven, Gradle pour SCA) | Non | Oui (CLI) | Oui (CLI, installation auto) |
| Identité et droits | Token SonarQube utilisateur, permissions du projet | Droits de l'utilisateur local | Droits de l'utilisateur local | Compte Snyk | OAuth ou token d'org | Clé API ou OAuth | Token de compte |
| Audit côté serveur | Logs d'accès SonarQube et LB | **Aucun** (local) | Aucun | Côté Snyk | Côté Semgrep | Côté Checkmarx | Côté Codacy |
| Risque d'injection de prompt (code lu par l'agent) | Moyen | **Élevé** (l'agent peut agir) | Faible | Moyen | Moyen | Moyen | Moyen |

Dans tous les cas, **le code ou les vulnérabilités lus par le MCP partent vers le LLM** choisi par le client (Bob, Codex). Avec un LLM interne, ce risque disparaît ; avec ChatGPT ou l'API OpenAI, il reste entier, quel que soit le MCP.

### 4.3 Déploiement on-prem sans sortie Internet

| Solution | Faisable sans Internet ? | Commentaire |
| --- | --- | --- |
| Sonar MCP | ✅ | Voir étude 01 (image mirrorée ou mode intégré au cluster) |
| JetBrains IDE MCP | ✅ | Le plugin est livré avec l'IDE. Licences IDE via un License Vault ou serveur de licences JetBrains interne (à confirmer) |
| resharper-cli-mcp | ✅ | Paquets NuGet et outils `jb` à mirrorer en interne |
| Semgrep MCP open source | ⚠️ | Scan local possible ; règles à mirrorer ; maintenance du dépôt à vérifier |
| Snyk | ❌ | Snyk Code analyse côté cloud Snyk (non confirmé dans la page MCP ; un « Snyk Code Local Engine » existe pour l'entreprise, non étudié ici) |
| Semgrep plateforme | ❌ | Endpoint SaaS |
| Checkmarx | ❌ pour Checkmarx One | La documentation ne dit pas si CxSAST on-prem expose un MCP |
| Codacy | ❌ | API Codacy cloud ; prise en charge de Codacy self-hosted non mentionnée |

### 4.4 Coût

| Solution | Coût du MCP | Coût sous-jacent |
| --- | --- | --- |
| Sonar MCP | Aucun surcoût publié (à confirmer, voir étude 01) | Licence Data Center déjà payée |
| JetBrains IDE MCP | Inclus dans l'IDE | Licences Rider ou IntelliJ IDEA Ultimate par développeur (Community à vérifier) |
| resharper-cli-mcp | Gratuit | ReSharper Command Line Tools gratuits ; coût de maintenance interne d'un composant communautaire |
| Snyk, Semgrep, Checkmarx, Codacy | Inclus dans l'abonnement | Abonnement SaaS par développeur ; certaines fonctions (Semgrep Teams/Enterprise, remédiation Checkmarx Assist) exigent un plan supérieur |

Les tarifs n'ont pas été vérifiés : ils sont négociés et changent souvent.

### 4.5 Maturité

| Solution | Maturité | Constat |
| --- | --- | --- |
| Sonar MCP | Moyenne | Officiel, intégré au serveur depuis 2026.3, évolutions très rapides |
| JetBrains IDE MCP | Moyenne à élevée | Officiel depuis 2025.2, intégré et activé par défaut en 2026.2 |
| resharper-cli-mcp | Faible | Mainteneur unique, activité non mesurable |
| Snyk Studio MCP | Moyenne | Versions fréquentes (1.15.x en décembre 2026) ; ancienne page « experimental » |
| Semgrep plateforme | Faible | Bêta depuis novembre 2026 |
| Checkmarx | Moyenne | Officiel, périmètre limité (pas de changement de triage) |
| Codacy | Moyenne | Officiel, versions 0.6.x |

### 4.6 Compatibilité IBM Bob et OpenAI

| Solution | IBM Bob (`mcp.json`) | Codex CLI | ChatGPT, API Responses (MCP distant) |
| --- | --- | --- | --- |
| Sonar MCP | ✅ stdio ou URL `/mcp` du cluster | ✅ | ❌ chez vous (serveur non exposé sur Internet) |
| JetBrains IDE MCP | ✅ par copie de la config stdio ou HTTP Stream (non testé avec Bob) | ✅ configuration automatique proposée par l'IDE | ❌ (serveur local au poste) |
| resharper-cli-mcp | ✅ stdio | ✅ stdio | ❌ |
| Snyk | ✅ stdio | ✅ (guide officiel) | ❌ pas de MCP distant |
| Semgrep plateforme | ✅ si Bob accepte un MCP distant avec OAuth (à vérifier) | ✅ | ✅ techniquement, mais SaaS à SaaS |
| Checkmarx | ✅ avec clé API | ✅ (OAuth prédéfini non pris en charge, clé API à utiliser) | ✅ techniquement |
| Codacy | ✅ stdio | ✅ stdio | ❌ |

## 5. Exemples de configuration (complément à l'étude 01)

### 5.1 MCP JetBrains (Rider ou IntelliJ) dans IBM Bob

La documentation JetBrains ne fournit pas de JSON générique : elle demande de copier la configuration générée par l'IDE (*Settings, Tools, MCP Server, Manual client configuration, Copy Stdio Config*). Le bloc ci-dessous montre seulement la forme attendue dans le `mcp.json` de Bob ; **remplacez `command` et `args` par ce que l'IDE a copié**, ne les inventez pas.

```jsonc
// Bob : mcp.json (global ou .bob/mcp.json dans le projet, voir étude 01)
{
  "mcpServers": {
    "sonarqube": { /* inchangé, voir étude 01 */ },
    "rider": {
      // Coller ici le contenu de "Copy Stdio Config" généré par Rider 2026.2
      "command": "<chemin fourni par l'IDE>",
      "args": ["<arguments fournis par l'IDE>"],
      // Ne jamais pré-approuver les outils à risque
      "alwaysAllow": ["get_file_problems", "lint_files", "search_symbol", "get_symbol_info"]
    }
  }
}
```

Réglages à faire **dans l'IDE** avant d'activer le serveur :

1. Décocher *Enabled* pour `execute_terminal_command`, `execute_run_configuration`, tous les outils base de données et `execute_tool` (routeur), au moins pendant le pilote.
2. Laisser le **Brave mode désactivé** (confirmation à chaque commande).
3. Garder `apply_patch`, `create_new_file` et `rename_refactoring` uniquement si l'agent doit modifier le code ; Bob demande de toute façon une validation.

### 5.2 MCP JetBrains dans Codex CLI

Rider et IntelliJ proposent une configuration automatique pour Codex (bouton *Auto-configure*), qui écrit dans `~/.codex/config.toml`. Après coup, vérifiez le fichier et ajoutez seulement la restriction d'outils :

```toml
# ~/.codex/config.toml (extrait, après auto-configuration par l'IDE)
[mcp_servers.rider]
# command / args (ou url) : laissés tels qu'écrits par l'IDE
enabled_tools = ["get_file_problems", "lint_files", "search_symbol", "get_symbol_info", "apply_patch"]
```

`enabled_tools` est une option documentée par Codex ; sa présence dans votre version de Codex est à vérifier.

### 5.3 resharper-cli-mcp (si Visual Studio + ReSharper est l'IDE imposé)

C'est la seule façon d'exposer les inspections ReSharper à un agent sans Rider. Composant communautaire : à faire auditer par la sécurité avant usage, et à mirrorer en interne. Consultez le README du projet pour la commande exacte (prérequis indiqués : SDK .NET 10 et ReSharper Command Line Tools installés comme outils globaux .NET).

## 6. Verdict

| Situation | Recommandation |
| --- | --- |
| Besoin de vérifier quality gate, issues partagées, hotspots, couverture | **Sonar MCP**, seul à couvrir ce besoin dans votre contexte |
| Développeurs .NET sous **Rider**, ou Java sous **IntelliJ**, avec un agent | **Ajouter le MCP JetBrains**, outils d'exécution désactivés, en complément de Sonar MCP |
| Développeurs .NET sous **Visual Studio + ReSharper** | Pas de MCP officiel : rester sur Sonar MCP + SonarQube for IDE. `resharper-cli-mcp` seulement après audit, ou attendre l'arrivée d'ACP/MCP dans ReSharper |
| Besoin SCA, secrets, conteneurs poussé | Hors du MCP : traiter dans le CI (Advanced Security de Sonar ou outil SCA interne) |
| Snyk, Semgrep plateforme, Checkmarx One, Codacy | **No-go** tant qu'aucune sortie Internet n'est autorisée ; à réétudier seulement si l'entreprise utilise déjà l'un de ces SaaS |
| Agents OpenAI distants (ChatGPT, API Responses) | **No-go** pour tous les MCP étudiés, pour la même raison que dans l'étude 01 |

**En résumé** : le MCP JetBrains n'est pas une alternative à Sonar MCP mais un complément « poste de travail ». Le couple recommandé est **Sonar MCP en lecture seule + MCP de l'IDE JetBrains bridé**, avec la quality gate du CI comme seul contrôle bloquant. Si vous voulez l'inclure au pilote de l'étude 01, ajoutez un sous-groupe de 3 à 5 développeurs Rider ou IntelliJ et un indicateur dédié : nombre d'issues Sonar nouvelles par PR, avec et sans le MCP de l'IDE.

## 7. Questions pour vous

1. « resharpr » désigne-t-il bien **JetBrains ReSharper** ? Vos développeurs .NET sont-ils sous Visual Studio + ReSharper, ou sous Rider ?
2. Quelle part du code est en .NET, en Java ou dans d'autres langages ?
3. Disposez-vous de licences JetBrains (Rider, IntelliJ Ultimate, All Products Pack) et d'un serveur de licences interne ?
4. L'entreprise utilise-t-elle déjà Snyk, Semgrep, Checkmarx ou Codacy ? Si oui, en SaaS ou on-prem ?
5. La politique de sécurité autorise-t-elle un agent IA à exécuter des commandes sur le poste (tests, build) ?

## 8. Points non vérifiés

| Point | Statut |
| --- | --- |
| Absence de MCP officiel pour ReSharper | Vérifié pour 2026.1 et 2026.2 (pages « What's new » et annonce) ; pourrait changer en 2026.3 |
| Absence de MCP officiel Qodana | Non trouvé dans la doc JetBrains ; seul un annuaire tiers en mentionne un |
| Compatibilité du MCP JetBrains avec IBM Bob | Non testée ; Bob accepte stdio et HTTP, donc probable |
| Licence JetBrains requise pour le MCP (Community vs Ultimate) | Non vérifiée |
| Lieu d'analyse de Snyk Code via MCP (cloud) | Non confirmé dans la page MCP de Snyk |
| État de maintenance du dépôt `semgrep/mcp` open source après l'annonce de la plateforme | Non vérifié |
| MCP pour Checkmarx CxSAST on-prem | Non documenté |
| Prise en charge de Codacy self-hosted par le MCP | Non mentionnée |
| Option `enabled_tools` de Codex | À vérifier dans votre version |

## Sources

Consultées le 9 décembre 2026.

**JetBrains**

- [Rider 2026.2 : MCP Server](https://www.jetbrains.com/help/rider/2026.2/mcp-server.html)
- [IntelliJ IDEA : MCP Server](https://jetbrains.com/help/idea/mcp-server.html)
- [ReSharper 2026.2 release (ACP, Junie)](https://blog.jetbrains.com/dotnet/2026/07/22/resharper-2026-2-release/)
- [What's new in ReSharper 2026.1](https://www.jetbrains.com/resharper/whatsnew/2026-1/)
- [Qodana Self-Hosted](https://jetbrains.com/qodana/self-hosted)

**Communautaire**

- [resharper-cli-mcp (Glama)](https://glama.ai/mcp/servers/andypgray/resharper-cli-mcp)

**Snyk**

- [Getting started with Snyk Studio](https://docs.snyk.io/agent-security/agentic-security-with-snyk-studio/getting-started-with-snyk-studio.md)
- [Snyk Studio : Codex CLI guide](https://docs.snyk.io/integrations/snyk-studio-agentic-integrations/quickstart-guides-for-snyk-studio/codex-cli-guide)
- [snyk/studio-mcp (pkg.go.dev)](https://pkg.go.dev/github.com/snyk/studio-mcp)

**Semgrep**

- [Semgrep MCP Server (blog, 12 novembre 2026)](https://semgrep.dev/blog/2026/semgrep-mcp-server)
- [semgrep/mcp (GitHub)](https://github.com/semgrep/mcp)

**Checkmarx**

- [Checkmarx MCP Server : interacting with Checkmarx One via AI assistant](https://docs.checkmarx.com/en/34965-659697-mcp-server---interacting-with-checkmarx-one-via-ai-assistant.html)

**Codacy**

- [Codacy MCP Server README (v0.6.22)](https://unpkg.com/@codacy/codacy-mcp@0.6.22/README.md)

**SonarSource, IBM, OpenAI** : voir les sources de l'[étude 01](./01-sonarqube-mcp-etude.md#sources).

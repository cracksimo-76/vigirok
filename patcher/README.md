# VIGIROK Patch Manager — pilote Windows 11

## Périmètre et architecture

Le Patch Manager public affiche les CVE issues du centre de décision et leur **qualité documentaire**. Une référence Patch, un score CVSS ou un ajout KEV ne permet pas de déterminer qu'un poste est vulnérable ou qu'un installateur est sûr. Le site ne dispose d'aucun inventaire, identifiant de poste ni droit d'administration.

Le script PowerShell local **Vigirok-Patcher.ps1** est un premier moteur d'installation. Il interroge Windows Update Agent (WUA) et utilise le service d'actualisation déjà configuré sur le poste, sans le remplacer ni désactiver les stratégies d'entreprise. WUA gère les téléchargements et les contrôles natifs de confiance des mises à jour selon la politique Windows. VIGIROK n'ajoute aucun certificat, ne télécharge aucun script depuis un bulletin de CVE, n'exécute aucun lien Patch et ne contourne pas la politique de signature. Il ne vérifie pas indépendamment la chaîne d'approvisionnement d'un éditeur : suspendre les approbations si une source est compromise.

Première cible : **poste Windows 11 de laboratoire**, avec approbation d'une seule mise à jour logicielle classée Security Updates, non facultative et applicable, identifiée par son UUID WUA et sa révision exacte. Les serveurs Windows, les pilotes, les mises à niveau fonctionnelles, les mises à jour facultatives et les candidats nécessitant une interaction sont exclus. Ce pilote n'est pas homologué et aucun essai réel de déploiement n'est effectué par GitHub Actions.

## Prérequis

- Windows 11 de test, idéalement une VM réinitialisable, Windows PowerShell 5.1.
- Utiliser une version du script revue, conservée dans un dossier local dont seules les personnes administratrices autorisées contrôlent l'écriture. Le script n'est pas signé dans cette RC ; le signer selon les règles locales avant production. Ne pas modifier ou contourner la politique d'exécution.
- Pour une installation : ouvrir une session administrateur, vérifier l'autorisation de maintenance, la sauvegarde ou le point de restauration réellement exploitable, la capacité de retour arrière et le périmètre du correctif. Préparer un dossier local de journaux accessible en écriture uniquement aux administrateurs. Ne pas le placer dans un dossier public, synchronisé ou Git.
- Le mécanisme d'approbation est **local**, pas une authentification/RBAC centralisée. Ne pas exposer le moteur via une API ou un compte de service distant.

## Mode opératoire (laboratoire)

### 1. Autotests sans accès à Windows Update

```powershell
.\Vigirok-Patcher.ps1 -Mode SelfTest
```

### 2. Analyse réelle des mises à jour disponibles (sans installation)

```powershell
.\Vigirok-Patcher.ps1 -Mode Scan
```

En l'absence de paramètre, le mode Scan s'applique. Il interroge WUA, liste les identifiants, révisions, KB, conditions de blocage, état de licence et redémarrage en attente. Un résultat vide ne signifie pas que le poste est intégralement sécurisé.

### 3. Simuler un correctif exact

Reporter l'identifiant et la révision effectivement obtenus au Scan, puis vérifier la KB dans le bulletin Microsoft et les impacts applicatifs.

```powershell
.\Vigirok-Patcher.ps1 -Mode Plan -UpdateId $id -Revision $revision
```

Le mode Plan ne télécharge ni n'installe et n'accepte pas de licence. Si la licence n'est pas encore acceptée, lire ses conditions et utiliser explicitement `-AcceptEula` dans la simulation pour vérifier les autres gardes, puis uniquement en cas d'autorisation légitime dans Apply.

### 4. Exécuter automatiquement une installation approuvée

Exemple à adapter **sur un seul poste pilote** : renseigner les variables à partir du ticket de changement, du scan et de la fenêtre de maintenance réelle. Aucune valeur d'identifiant ou de date n'est prédéfinie.

```powershell
.\Vigirok-Patcher.ps1 -Mode Apply -UpdateId $id -Revision $revision `
  -TargetComputer $postePilote -ChangeTicket $ticket `
  -WindowStartUtc $debutUTC -WindowEndUtc $finUTC `
  -JournalPath $nouveauJournalLocal `
  -ExecuteApprovedPlan -RecoveryConfirmed
```

Les dates sont au format UTC `AAAA-MM-JJTHH:mm:ssZ`, sur une fenêtre d'au plus 8 h. Une réserve minimale de 30 minutes est exigée au déclenchement, avant le téléchargement et avant le début d'installation. Ce contrôle ne garantit pas la durée totale de WUA : ne pas interrompre brutalement une installation si elle dépasse la fenêtre. Le répertoire du journal doit être local, déjà existant, non redirigé et protégé par ACL ; le chemin .jsonl doit être **nouveau**. Le script ne remplace jamais un journal existant. Le verrou empêche deux exécutions VIGIROK concurrentes.

Le moteur revalide la mise à jour exacte avant et après téléchargement, contrôle les résultats globaux et individuels, s'arrête dès une erreur ou un état ambigu, et ne force ni installation ni redémarrage. L'autorisation de maintenance et de reprise n'est pas une preuve technique de sauvegarde : l'équipe doit la vérifier.

### 5. Vérifier après l'installation

```powershell
.\Vigirok-Patcher.ps1 -Mode Verify -UpdateId $id -Revision $revision
```

Si un redémarrage est nécessaire, le résultat `installation_redemarrage_a_planifier` signifie que la correction n'est pas encore confirmée. Le script ne redémarre jamais ; les autres mécanismes Windows peuvent appliquer leur propre politique de redémarrage. Effectuer la vérification après un redémarrage autorisé. Une révision supersédée peut ne plus être vérifiable par son identité historique ; dans ce cas, recouper les KB, l'historique WUA et le bulletin éditeur. Une installation réussie ne prouve pas la disparition de toutes les CVE de l'équipement.

Ne pas relancer automatiquement une installation en échec ou interrompue : examiner le journal et l'état Windows, puis utiliser un nouveau ticket et un nouveau journal si une nouvelle intervention est autorisée. Le champ Uninstallable est indicatif ; aucune désinstallation ou récupération automatique n'est effectuée. Suivre la procédure de restauration validée en cas de régression.

## Automatisation et limites

Le pipeline WUA s'exécute automatiquement après qualification et approbation précises, sans intervention intermédiaire dans le cas nominal. Un administrateur pourra, après validation en laboratoire, planifier une exécution **ponctuelle** via son outil local de gestion des postes ou le Planificateur de tâches en utilisant exactement les paramètres approuvés. Ne pas créer de tâche récurrente qui réutilise une ancienne autorisation. Aucune tâche n'est créée par VIGIROK.

- Aucun déploiement de masse, inventaire distant, serveur de commande, secret ou journal privé dans GitHub.
- Aucun lien automatique CVE → KB exécuté : le rapprochement avec les bulletins MSRC nécessite encore une validation.
- Pas de prise en charge Windows Server, Linux, Citrix, équipements réseau, iPadOS, Android, ni applications tierces dans ce pilote.
- Pas de correctif automatique sur une base publique potentiellement périmée. La vue publique et le moteur local sont volontairement séparés.
- Les tests CI utilisent des données synthétiques, sans COM WUA en mode SelfTest ; la validation du téléchargement, de l'installation et des politiques WSUS nécessite ensuite une VM Windows 11 autorisée.

## Références Microsoft

- https://learn.microsoft.com/en-us/windows/win32/wua_sdk/searching--downloading--and-installing-updates
- https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search
- https://learn.microsoft.com/en-us/windows/win32/wua_sdk/iupdateinstaller-properties
- https://learn.microsoft.com/fr-ca/previous-versions/windows/desktop/ff357803(v=vs.85)

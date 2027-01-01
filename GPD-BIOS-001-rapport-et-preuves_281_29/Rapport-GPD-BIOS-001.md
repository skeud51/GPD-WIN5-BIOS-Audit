# GPD WIN 5 · BIOS 2.25 et 2.29

**GPD-BIOS-001 · Audit statique comparatif**  
Deux images AMI de 32 Mio extraites des archives fournies. Périmètre limité aux fichiers de distribution et aux documents publics.

> **Conclusion.** La 2.29 actualise la plateforme AMD et abaisse potentiellement la vitesse mémoire par défaut. Les bénéfices les mieux étayés concernent des mesures de sécurité et un gel très particulier en charge GPU et NPU simultanée. Aucun élément ne démontre une correction de WinRE ou des redémarrages ordinaires.

**Point de décision.** [GPD international](https://www.gpd.hk/gpdwin5firmwaredriver) et [GPD Chine](https://softwincn.com/gpdwin5gjxz) datent la 2.29 du 11 décembre 2026 et annoncent qu’un retour au BIOS précédent ne sera plus pris en charge. La possibilité matérielle d’un retour n’a pas été testée. Pour un appareil stable dont le seul problème serait WinRE, les preuves recueillies ne justifient pas de présenter cette version comme un remède.

## 1. Bilan des preuves

| Sujet | BIOS 2.25 | BIOS 2.29 | Niveau de preuve |
|---|---|---|---|
| Base AMD | StrixHaloPI-FP11 1.0.0.2a | 1.0.0.2e | Confirmé dans quatre modules |
| Microcode CPU B700 | 0B700037 | 0B70003E | Confirmé dans les deux copies |
| Gestion d’énergie SMU | 10.100.7.0 | 10.100.16.0 | Confirmé après décompression |
| Plafond mémoire par défaut | Auto | 7 500 MT/s | Confirmé dans les fichiers. Débit effectif inconnu |
| Profils mémoire SPD par banque | 21 entrées, 12 contenus distincts | 23 entrées, 14 contenus distincts | Deux références supplémentaires |
| Contrôleurs USB-C | 8 blocs TI et Infineon | 8 identiques | Évolution distincte des pilotes USB |
| Contrôleur embarqué ITE | Daté du 27/11/2025 | Daté du 26/11/2026 | Contenu modifié. Effet sur les ventilateurs inconnu |
| Tables ACPI repérées | 81 | 77 identiques, 4 modifiées | Trois changements AML et un identifiant AMI |
| WinRE et redémarrage | Aucun essai fonctionnel | Aucun correctif établi | Pas de preuve comparative sur machine |

**Lecture.** « Confirmé » qualifie un contenu ou une modification vérifiable. Aucun gain de FPS, de consommation, de température, d’autonomie ou de fiabilité sur une console physique n’a été mesuré.

## 2. Le changement mémoire à retenir

**Le réglage de vitesse maximale passe d’Auto à 7 500 MT/s.** La [fiche technique GPD](https://www.gpd.hk/gpdwin5techspecs34524234456) annonce de la LPDDR5x à 8 000 MT/s. Si une machine passait effectivement de 8 000 à 7 500 MT/s, le débit théorique à largeur de bus constante diminuerait de 6,25 %. Ce calcul conditionnel ne prédit ni le débit réel ni les performances du GPU intégré.

Trois observations indépendantes dans leur forme étayent le changement du réglage.

1. **Menu AMD CBS.** Dans `CbsSetupDxeSTXH` (GUID `C5440ED5-9BA4-4ABE-BAF6-F45468481DCD`), la question IFR `0x43`, « Maximum Memory Data Clock Speed », pointe vers `AmdSetup`, magasin `0x5000`, décalage `0x60`. Le bit de défaut standard `0x10` passe d’Auto (`0xFFFF`) à 7 500 (`0x1D4C`). Les options 7 500 et 8 000 existent dans les deux versions. [Options et octets IFR](preuves/options-memoire.csv) · [Définition EDK II du bit](https://raw.githubusercontent.com/tianocore/edk2/master/MdePkg/Include/Uefi/UefiInternalFormRepresentation.h).
2. **Valeurs d’usine.** Les deux copies de la variable `AmdSetup` de 1 522 octets changent uniquement aux positions `0x60–61`, de `FF FF` à `4C 1D`. Une copie est directement vérifiable à l’adresse `0x019C0678` dans les deux BIN. [Variables NVAR](preuves/NVAR.csv).
3. **Configuration de la plateforme AMD.** La 2.29 ajoute la valeur 16 bits `0x1D4C` pour l’identifiant `0x1C59A1B1` dans quatre enregistrements APCB, notamment à `0x00576110`. En 2.25, l’identifiant existe dans le code CBS, sans cette entrée de données. Le code charge le mot à `+0x60` et compare à `0xFFFF` avant de sélectionner cet identifiant. [Relevé et contexte binaire](preuves/memoire.csv) · [Analyse concordante sur un autre système Strix Halo](https://github.com/spicchio72/strix-halo-memory-research/blob/main/README.md).

**Limite importante.** La question voisine « Active Memory Timing Settings » reste sur Auto. La visibilité des menus, les valeurs mémorisées avant la mise à jour et les choix d’initialisation peuvent influencer la vitesse négociée. L’image distribuée ne permet pas de lire l’état de la console. L’intention de stabiliser la RAM demeure une hypothèse.

**Compatibilité mémoire probable.** Le groupe MEMG de l’APCB de sauvegarde passe de 10 152 à 10 920 octets de données. Les 21 anciens corps SPD sont retrouvés par contenu. Deux nouveaux profils portent les références `K3KL9L90DM-MGCU` et `K3KL8L80CM-MGCT`. Certains masques de carte et l’ordre des entrées changent. Le type 39h s’allonge de 32 octets. Les 14 blocs PMU et données associés par banque restent identiques. La population exacte de machines bénéficiaires est inconnue. [Profils SPD](preuves/SPD.csv) · [Groupes APCB](preuves/APCB.csv) · [Inventaire AMD](preuves/AMD-PSP-SMU.csv).

## 3. Plateforme AMD et bénéfices probables

**Passage AGESA confirmé.** Le marqueur `AGESA!V9` précède la chaîne complète `StrixHaloPI-FP11 1.0.0.2a` ou `1.0.0.2e` dans AmdSmbiosDxe, AmdVersionDxe, AmdPbsSetupDxe et deux copies d’AmdVersionPei. Dans AmdVersionDxe, GUID `29D40F30-E8BF-4803-88A6-4247A29A5318`, la chaîne se trouve à `0x023A9EE7` puis `0x023F87E7` dans les flux décompressés. [Les dix occurrences](preuves/AGESA.csv). Le [guide DROIX de la 2.25](https://droix.net/knowledge-base/article/how-to-update-the-gpd-win-5-bios/) mentionne déjà la branche 2a et un ajustement des identifiants DDR.

| Composant | Champ ou taille en 2.25 | Champ ou taille en 2.29 |
|---|---|---|
| Microcode AMD, signature 0000B700 | 0B700037 du 19/10/2025 | 0B70003E du 03/07/2026 |
| SMU principal, type 08h | 0x0A640700, 393 216 octets utiles | 0x0A641000, 393 216 octets utiles |
| Management SMU et Mini-SMU | 0xFF641D00 | 0xFF641E00 |
| PSP initial, récupération A/B et OS sécurisé | 0x00400064 | 0x00400465 |
| Chargeur AGESA étape 0 | 0x53121014 | 0x53121018 |
| MPIO et microcontrôleur d’affichage MCU-B | 0x001002FA et 0x0000E24D | 0x001007A2 et 0x0000E2CD |
| TPM lite, taille stockée | 383 756 octets | 525 312 octets |

Dans chacune des deux arborescences PSP L2, 25 fichiers directs sur 44 changent. Dans chacune des deux arborescences BIOS L2, 4 sur 20 changent. Ces totaux excluent les sous-parties imbriquées. Les mots bruts des composants AMD sont lus à `+0x60` des en-têtes `$PS1` en petit-boutiste. Leur nomenclature interne n’est pas assimilée à une version commerciale. [Table complète, positions et SHA-256](preuves/AMD-PSP-SMU.csv) · [Identification AMI et microcodes](preuves/identification.csv).

**Contrôle du SMU.** Le bloc principal commence à `0x00372800` puis `0x00395300`. Il passe du stockage brut à zlib. Le mot de version se répète deux fois au début de la charge décodée, également dans les types 12h et 2Ah. Les empreintes des charges diffèrent après décompression. La réduction de taille du bloc stocké ne traduit donc pas à elle seule une suppression de fonctions.

### Sécurité documentée par AMD

AMD publie les seuils suivants pour la famille Strix Halo PI-FP11. Les dates correspondent aux mises à disposition des constructeurs. L’intégration des mesures dans la branche 2e est **probable**, sous réserve des options OEM, des rétroportages et du composant effectivement actif.

| Base AMD | Mesure publiée | Source |
|---|---|---|
| 2b · 29/12/2025 | Protections SMM, dont AOD, CVE-2024-36345 et CVE-2024-36343 | [AMD-SB-4017](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-4017.html) |
| 2c et 2d · 08/06 et 09/08/2026 | fTPM puis Pluton selon configuration, CVE-2026-6726 et CVE-2026-6727 | [AMD-SB-7064](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7064.html) |
| 2d · 09/08/2026 | Mesure EDK II en mode SMM, CVE-2026-14968 | [AMD-SB-4018](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-4018.html) |
| 2e · 27/10/2026 | Protection TSA en SMM, CVE-2026-18448. AMD accepte aussi un correctif EDK II séparé | [AMD-SB-7072](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7072.html) |

**Stabilité sous charge mixte.** Dans [ROCm/TheRock, incident 8709](https://github.com/ROCm/TheRock/issues/8709), le contributeur harkgill-amd indique que le premier PMFW corrigeant un gel Data Fabric en charge simultanée GPU et NPU est le 10.100.8.0. Les deux images encadrent ce seuil. C’est une piste précise de gain pour cette charge. Le même fil rapporte des erreurs résiduelles sous 10.100.16.0 sur une autre machine. Aucune conclusion générale sur les plantages de Windows ou sur WinRE n’en découle.

## 4. WinRE, démarrage et réinitialisation

**Aucun correctif WinRE démontré.** Aucun littéral WinRE, Winre.wim, Windows Recovery ou RecoverySequence trouvé en ASCII ou UTF-16LE dans les deux flux UTEF. Les références à `bootmgfw.efi` et BootNext existent dans les deux versions. Cette recherche ne peut pas exclure une correction indirecte. [Recherches et occurrences](preuves/recherche.csv).

Les images des modules Recovery, FsRecovery et NvmeRecovery sont identiques. Les modules de récupération A/B d’AMD relèvent du firmware. [Microsoft décrit WinRE](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-recovery-environment--windows-re--technical-reference) comme un environnement Windows fondé sur Windows PE. Son image et les données de démarrage de la console ne figurent pas dans ces deux distributions BIOS.

**Les deux pilotes ResetSystem ont changé de façon très limitée.** Dans ResetSystemRuntimeDxe (10 752 octets) et ResetSystemPei (4 224 octets), seuls six octets changent par image. Les six opérandes 32 bits `276, 23A, 277, 244, 243, 278` en hexadécimal augmentent chacun de un. Ce profil exact se retrouve dans 39 GUID distincts, y compris des modules mémoire, veille et USB-C.

La base de configuration PEI passe de 761 à 763 entrées. Pour ces six correspondances, les types et valeurs stockées concordent après décalage, dont une entrée sans valeur stockée dans les deux versions. **Une renumérotation est beaucoup plus plausible qu’une modification ciblée de la logique de redémarrage.** ResetSmi et PowerButton sont inchangés. Bds, Nvme, NvramDxe et FmpCapsuleUpdate changent aussi, avec des conséquences fonctionnelles indéterminées. [Différences par exécutable](preuves/deltas-images.csv) · [Bases PCD](preuves/PCD.csv) · [Comparaison des indices](preuves/indices-PCD.csv) · [Format EDK II](https://raw.githubusercontent.com/tianocore/edk2/master/MdeModulePkg/Include/Guid/PcdDataBaseSignatureGuid.h).

**Témoignages à distinguer.** Un [échec de passage à la mise à jour](https://www.reddit.com/r/gpdwin/comments/1yjxy44/gpd_win_5_bios_update_229/) se produit avant installation effective. Un [second utilisateur sous 2.29](https://www.reddit.com/r/gpdwin/comments/1yx21m2/bucle_reinstalacion_gpdwin_5/) décrit un SSD absent de l’installateur USB GPD et un retour au système. Aucun des deux ne compare le démarrage de WinRE intégré sous les deux BIOS.

## 5. ACPI, USB et gestion thermique

UEFIExtract identifie 80 tables. Une recherche complémentaire de signatures SSDT et DSDT avec longueur et somme de contrôle valides trouve une **81e table**, ALIB, embarquée dans AmdNbioDxe. Sur ces 81 objets statiques, 77 sont identiques. Le système peut adapter ou ne pas charger certaines tables au démarrage.

| Table modifiée | Constat précis | Interprétation et limite |
|---|---|---|
| SSDT ALIB | 33 971 → 33 980 octets. Dans A018, insertion à +0x2185 de `A2 08 93 41 31 35 38 0A 00` | Ajout d’une attente tant que A158 vaut zéro, avant de le remettre à zéro. Cohérent avec la synchronisation d’un échange SMU. Aucun délai réel mesuré |
| SSDT AOD | 4 973 → 4 966 octets. Disparition de la déclaration du mutex SMLO. Drapeau de la méthode AM05 de 0x01 à 0x09 | La méthode à un argument devient sérialisée. Cela ne prouve pas qu’un blocage utilisateur ait été corrigé |
| SSDT SECBIO | 118 → 127 octets. Pour ISP1, identifiant matériel AMDI1591, l’objet _UID passe de zéro à la chaîne _SB.ISP1 | Identité ACPI du périphérique modifiée. Effet sur le pilote inconnu |
| FIDT AMI | 156 octets. Seuls changent le nom de projet, la version et l’horodatage | Somme non renseignée dans les deux modèles statiques. Aucune conclusion sur la table publiée en fonctionnement |

Le champ A158 est associé à l’index `0x03B10978`, suivi d’arguments à partir de `0x03B10998`. Ces valeurs concordent avec les registres de réponse et d’arguments d’une interface SMU de la famille Strix dans [RyzenAdj](https://github.com/FlyGoat/RyzenAdj/blob/master/lib/nb_smu_ops.c). Ce rapprochement technique reste une interprétation. L’attente ajoutée ne contient pas de temporisation explicite dans ses neuf octets. [Tables et empreintes](preuves/ACPI.csv) · [Écarts AML](preuves/ACPI-differences.csv) · [Codes AML ACPICA](https://raw.githubusercontent.com/acpica/acpica/master/source/include/amlcode.h) · [Spécification AML](https://uefi.org/specs/ACPI/6.4_A/20_AML_Specification.html).

**USB.** Les huit blocs de configuration ou de firmware TI et Infineon ainsi que les deux SSDT CPMUCSI sont identiques. Des différences persistent dans AmdUsb4Dxe, UsbRtDxe et UsbPei. AmdCpmUcsiDxe présente seulement le motif des six indices. Le [guide japonais de GPD Store](https://gpdstore.net/ja/kb/gpd-win-5-ja/kb-article/how-to-update-the-gpd-win-5-bios/) attribue l’optimisation USB4 des stations graphiques à la 2.23. La [page chinoise de GPD](https://softwincn.com/gpdwin5gjxz) attribue au point 12 de MotionAssistant 1.2.0.9 le correctif du plafond de 65 W bloqué sur USB-C. Ces deux éléments ne permettent pas d’attribuer un gain USB à la 2.29.

**Ventilateurs et énergie.** À `0x000B1000`, le bloc ITE de 131 072 octets présente 27 496 positions différentes. Ses mentions internes `ITE EC-V14.6` et `VER:0.15.00` restent identiques. Ses horodatages passent du 27 novembre 2025 au 26 novembre 2026. L’identifiant EC visible sur la console et le chargement effectif de cette image sont inconnus. Le décompte des octets inclut de possibles déplacements de code.

La DSDT de 38 600 octets, les SSDT THERMAL0, CPMEC, ACDC, OEMPMF et CPMPMF et les exécutables AmdCpmPmfBoardDxe et AmdCpmPmfDxe restent identiques. Les changements de SMU, d’EC et d’ALIB rendent possibles des effets indirects. Aucune preuve d’une nouvelle courbe de ventilation, d’un TDP différent ou d’un gain d’autonomie. L’interface de ventilateur externe annoncée dans le [communiqué GPD du 11 décembre](https://www.gpd.hk/newsinfo/3233666.html) concerne la **WIN Max 3**. [Contrôleurs, EC et microcode](preuves/controleurs.csv).

## 6. Comparaison UEFI et changements inexpliqués

Les deux images contiennent 11 occurrences de volumes et 577 fichiers FFS chacune. Après exclusion des cinq remplissages, les 572 occurrences correspondent exactement par GUID de fichier dans le même volume, en conservant les copies de secours. **Aucun GUID de fichier ajouté ou retiré.** Certains fichiers changent de position.

| Comparaison par contenu | Identiques | Différents | Total |
|---|---:|---:|---:|
| Fichiers FFS hors remplissage, occurrences | 196 | 376 | 572 |
| Fichiers regroupés par GUID distinct | 169 | 279 | 448 |
| Images PE ou TE complètes | 140 | 349 | 489 |
| Sections exécutables avant normalisation | 146 | 343 | 489 |
| Sections exécutables après normalisation | 216 | 273 | 489 |
| Code normalisé regroupé par GUID | 163 | 220 | 383 |

**Comment lire les chiffres.** Les fichiers conteneurs figurent dans les totaux avec leurs enfants. Le contenu logique est la suite ordonnée des types de sections et de leurs corps décompressés, avec longueurs. Les fichiers sans sections sont comparés par corps. Les empreintes FFS complètes sont aussi fournies. Le code PE et TE est comparé séparément, en soustrayant la base d’image aux emplacements de relocation HIGHLOW et DIR64. Cette opération explique 70 écarts de code. Les différences restantes peuvent encore refléter une recompilation, des déplacements de données ou des indices modifiés. Elles ne comptent pas des correctifs.

**Autres écarts non attribués.** CryptoPei passe de TE à PE dans les deux volumes de démarrage. La taille des sections exécutables de TlsDxe augmente de 888 480 à 1 086 048 octets. Plusieurs pilotes SMBus et les modules CryptoDXE et CryptoSMM changent aussi. Les enveloppes authentifiées Secure Boot diffèrent, mais les corps PK, KEK, db et dbx et leurs dix listes de signatures sont identiques. Aucun remplacement de certificat d’usine démontré. [Modules FFS](preuves/modules-UEFI.csv) · [Exécutables](preuves/executables-UEFI.csv) · [Sections](preuves/sections.csv) · [Secure Boot](preuves/SecureBoot.csv) · [Format TE](https://uefi.org/specs/PI/1.8A/V1_TE_Image.html).

## 7. Empreintes et méthode

| Objet | SHA-256 |
|---|---|
| Archive 2.25 RAR | `8F4D6C1EA9B48857E69B7BED9B20097A42214B7023FCA0CFAB72D64BD6B9C9E2` |
| Archive 2.29 ZIP | `FC3A507C43027C505D037A1C9F42AF98DD3781C47E0B21D8B63B1BDF02A2290B` |
| Image BIOS 2.25 BIN | `F74F613B32AE23FD76F87EE2F7D713FB21692BD5A18CB5F4DF6F77DC537B5726` |
| Image BIOS 2.29 BIN | `9322BBF8942BBD5E777F6D341EB1B26F6DE1A1BBA80331106E174189CEE82375` |

Les identifiants AMI sont WIN5225 et WIN5229, noyau 05.36 dans les deux cas. Les dates internes de compilation sont le 22/12/2025 à 18 h 40 min 48 s et le 10/12/2026 à 19 h 24 min 37 s. Le paquet passe de 15 à 6 fichiers internes. Les documents AFU indiquent 5.16.05.0145 puis 5.17.00.0153. Le script de lancement de la 2.29 vise directement la version 64 bits. Les options de la commande de mise à jour restent identiques. Ces observations concernent la distribution.

**Intégrité.** Copies locales comparées aux originaux au début et à la fin, empreintes identiques. Extraction avec tar en lecture d’archives, y compris pour les conteneurs autoextractibles. Les 18 copies de lanceurs, pilotes et scripts GPD ont reçu le suffixe de sécurité `.inert` après extraction. Aucun lancement de ces fichiers, aucun flash, aucune installation système, aucun envoi des images sur Internet. Ces empreintes établissent l’identité des fichiers étudiés, sans authentifier leur provenance auprès de GPD. [Intégrité](preuves/integrite.csv) · [Inventaire et SHA-256](preuves/inventaire.csv).

**Reproductibilité.** [UEFIExtract 0.42.0 pour Windows 64 bits](https://github.com/LongSoft/UEFITool/releases/tag/v0.42.0) a été utilisé en mode UTEF avec données et métadonnées, après contrôle de l’empreinte de sa distribution. Les décalages supérieurs ou égaux à `0x02000000` désignent les données décompressées ajoutées à la suite du BIN dans `decomp.bin`. Les décalages ACPI et IFR relatifs sont signalés dans leurs relevés. Le script local `scripts/audit.py` produit les tableaux depuis les deux BIN et les flux UTEF.

Les **80 décompressions** (76 LZMA et 4 zlib) ont été reproduites avec Python et comparées octet par octet. Les 1 144 en-têtes FFS hors remplissage ont également été relus. UEFIExtract signale dans chaque version des objets AMD déjà référencés et un volume sans exécutable hors couverture connue à `0x01000090`. Ces messages sont communs aux deux versions. [Contre-vérifications](preuves/contre-verification.csv) · [Messages du parseur](preuves/messages.csv) · [Contrôles finaux](preuves/controle-analyse.txt).

**Limite de l’audit.** Les deux extrémités de la comparaison ne permettent pas d’attribuer un changement à une version intermédiaire précise. La mémoire réellement négociée, l’état de l’EC, la séquence de démarrage et les gains de stabilité, consommation ou bruit restent à mesurer sur matériel. Aucune intervention sur la WIN 5 n’a été réalisée.


# 🔬 LAB 19 — Snake : Exploitation SnakeYAML CVE-2022-1471 + Patch Smali Anti-Detection

> **Cours :** Sécurité des applications mobiles  
> **Niveau :** Hard — PwnSec CTF 2024 Mobile  
> **Environnement :** Windows 11 Pro — jadx-GUI 1.4.7 + apktool 2.9.3 + ADB 34.0.5  
> **Émulateur :** Pixel 3a API 28 — Android 9 (Pie) — x86  
> **Statut :** ✅ Complété — Flag obtenu

---

## 📋 Table des matières

1. [Vue d'ensemble](#-vue-densemble)
2. [Objectif du challenge](#-objectif-du-challenge)
3. [Prérequis](#️-prérequis)
4. [Étapes réalisées](#-étapes-réalisées)
   - [Étape 0 — Préparation de l'environnement](#étape-0--préparation-de-lenvironnement)
   - [Étape 1 — Analyse statique approfondie avec jadx-GUI](#étape-1--analyse-statique-approfondie-avec-jadx-gui)
   - [Étape 2 — Patch Smali : bypasser les détections Root / Emulator / Frida](#étape-2--patch-smali--bypasser-les-détections-root--emulator--frida)
   - [Étape 3 — Reconstruction, signature et installation de l'APK patché](#étape-3--reconstruction-signature-et-installation-de-lapk-patché)
   - [Étape 4 — Création du payload YAML (CVE-2022-1471)](#étape-4--création-du-payload-yaml-cve-2022-1471)
   - [Étape 5 — Lancement de l'application avec l'Intent approprié](#étape-5--lancement-de-lapplication-avec-lintent-approprié)
   - [Étape 6 — Récupération du flag via logcat](#étape-6--récupération-du-flag-via-logcat)
5. [Flag](#-flag)
6. [Analyse de sécurité](#-analyse-de-sécurité)
7. [Références](#-références)

---

## 🔭 Vue d'ensemble

**Snake** est un challenge **Hard** du PwnSec CTF 2024 Mobile combinant plusieurs techniques avancées :

- **Anti-reverse engineering** : détections root, émulateur et Frida via code natif
- **Patch Smali** : modification du bytecode Android pour contourner les protections
- **CVE-2022-1471** : exploitation de la désérialisation unsafe de SnakeYAML 1.33
- **Intent ADB** : déclenchement d'un flux caché via extra Intent
- **Analyse logcat** : récupération du flag depuis les logs système

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Flux d'attaque                              │
│                                                                     │
│  snake.apk                                                          │
│      │                                                              │
│      ▼                                                              │
│  jadx-GUI ──────────► Identifier BigBoss + flux Intent + protections│
│      │                                                              │
│      ▼                                                              │
│  apktool d ──────────► Décompiler → patcher Smali                   │
│      │                 (anti-root, anti-emulator, anti-Frida)       │
│      ▼                                                              │
│  apktool b + sign ───► snake_patched.apk installé                   │
│      │                                                              │
│      ▼                                                              │
│  Skull_Face.yml ─────► Payload CVE-2022-1471                        │
│  !!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]                  │
│      │                                                              │
│      ▼                                                              │
│  adb shell am start ► Intent SNAKE=BigBoss → parse YAML → BigBoss() │
│      │                 → stringFromJNI() → Log.d(flag)              │
│      ▼                                                              │
│  adb logcat ─────────► grep PWNSEC → FLAG 🚩                        │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Objectif du challenge

L'application Android implémente plusieurs mécanismes de protection anti-reverse (détection root, émulateur et Frida via librairie native). Elle lit un fichier YAML depuis le stockage externe et le parse avec **SnakeYAML 1.33** (vulnérable à **CVE-2022-1471**).

L'objectif est d'exploiter cette vulnérabilité de désérialisation unsafe pour instancier la classe cachée `BigBoss`. Cette classe charge une librairie native et, lorsqu'elle reçoit la chaîne `Snaaaaaaaaaaaaaake`, appelle une fonction JNI qui génère et affiche le flag dans **logcat**.

**Techniques principales :** Analyse statique (jadx + apktool), patch Smali, exploitation CVE-2022-1471, Intent ADB, logcat.

---

## 🛠️ Prérequis

| Outil | Version | Rôle |
|-------|---------|------|
| **jadx-GUI** | 1.4.7 | Analyse statique Java/Kotlin de l'APK |
| **apktool** | 2.9.3 | Décompilation/recompilation Smali |
| **apksigner** | 34.0.5 | Signature de l'APK patché |
| **ADB** | 34.0.5 | Communication avec l'émulateur + Intent |
| **Émulateur** | Pixel 3a API 28 Android 9 | API 28 recommandé — compatibilité protections |

> ⚠️ **API 28 (Android 9) recommandé** pour ce challenge — les versions plus récentes peuvent avoir des comportements différents avec les permissions stockage et les vérifications d'environnement.

---

## 🔄 Étapes réalisées

### Étape 0 — Préparation de l'environnement

**Création de l'émulateur API 28 dans Android Studio :**
- `Tools → Device Manager → Create Virtual Device`
- Modèle : **Pixel 3a**
- Image : **Android 9 (API 28) — x86 — sans Google Play**
- Nom AVD : `Snake_API28`

**Installation de l'APK original :**

```bash
adb install snake.apk
```
```
Performing Streamed Install
Success
```

**Comportement observé au premier lancement :**
```
Application fermée immédiatement → popup "Security check failed" ou fermeture silencieuse
```
→ Confirme la présence des protections anti-root/anti-émulateur → patch obligatoire.

**✅ Checkpoint Étape 0 :**
- [x] Émulateur `Snake_API28` (Pixel 3a — API 28 — Android 9) démarré
- [x] `snake.apk` installé
- [x] Comportement de fermeture immédiate confirmé → protections actives

---

### Étape 1 — Analyse statique approfondie avec jadx-GUI

**Objectif :** Comprendre le flux complet de l'application et identifier tous les points d'entrée et protections.

**Ouverture de l'APK :**
- jadx-GUI → glisser-déposer `snake.apk`
- Package principal : `com.pwnsec.snake`
- Classe d'entrée : `MainActivity`

#### 1.1 — Flux conditionnel dans MainActivity.onCreate()

```java
@Override
protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    setContentView(R.layout.activity_main);

    // === PROTECTIONS ANTI-REVERSE ===
    if (SecurityChecks.isRooted()) {
        showDialog("Security check failed.");
        finish();
        return;
    }
    if (SecurityChecks.isEmulator()) {
        showDialog("Security check failed.");
        finish();
        return;
    }
    // Détection Frida via la lib native (ports 27042/27047, /proc/maps)
    if (NativeLib.isFridaDetected()) {
        showDialog("Security check failed.");
        finish();
        return;
    }

    // === FLUX CACHÉ — déclenché uniquement via Intent ===
    String snakeExtra = getIntent().getStringExtra("SNAKE");
    if ("BigBoss".equals(snakeExtra)) {
        // Lire /sdcard/Snake/Skull_Face.yml
        File yamlFile = new File(
            Environment.getExternalStorageDirectory(), "Snake/Skull_Face.yml"
        );
        if (yamlFile.exists()) {
            try {
                String content = new String(Files.readAllBytes(yamlFile.toPath()));
                // Parsing SnakeYAML — VULNÉRABLE CVE-2022-1471
                Yaml yaml = new Yaml();
                yaml.load(content);   // ← point d'exploitation
            } catch (Exception e) {
                Log.e("Snake", "YAML parse error: " + e.getMessage());
            }
        }
    }
}
```

#### 1.2 — Classe BigBoss (cible de l'exploitation)

```java
package com.pwnsec.snake;

public class BigBoss {

    // Chargement de la librairie native au moment de l'instanciation
    static {
        System.loadLibrary("snake");  // charge libsnake.so
    }

    // Constructeur avec paramètre — appelé par SnakeYAML lors de la désérialisation
    public BigBoss(String input) {
        Bigboss(input);
    }

    // Méthode de vérification : si le bon mot est passé → appel JNI
    public void Bigboss(String input) {
        if ("Snaaaaaaaaaaaaaake".equals(input)) {
            // Appel JNI → génère le flag dynamiquement
            String flag = stringFromJNI();
            Log.d("SNAKE_FLAG", flag);   // flag affiché dans logcat
            Log.i("PWNSEC", flag);       // tag alternatif
        }
    }

    // Déclaration de la méthode native implémentée dans libsnake.so
    private native String stringFromJNI();
}
```

> 🔑 **Point clé :** `BigBoss` n'est **jamais instanciée** dans le flux normal. C'est la désérialisation YAML unsafe (CVE-2022-1471) qui force son instanciation avec le bon paramètre.

#### 1.3 — Protections identifiées dans SecurityChecks

```java
// Détection de root — méthode isRooted()
public static boolean isRooted() {
    // Check 1: Build.TAGS contient "test-keys"
    if (Build.TAGS != null && Build.TAGS.contains("test-keys")) return true;
    // Check 2: présence de fichiers su/superuser
    String[] suPaths = {"/system/app/Superuser.apk", "/sbin/su", "/system/bin/su",
                        "/system/xbin/su", "/data/local/xbin/su", "/data/local/bin/su"};
    for (String path : suPaths) {
        if (new File(path).exists()) return true;
    }
    // Check 3: exécution de "su" via Runtime
    try {
        Runtime.getRuntime().exec("su");
        return true;
    } catch (IOException e) { /* non rooté */ }
    return false;
}

// Détection d'émulateur — méthode isEmulator()
public static boolean isEmulator() {
    return (Build.FINGERPRINT.startsWith("generic")
         || Build.FINGERPRINT.startsWith("unknown")
         || Build.MODEL.contains("google_sdk")
         || Build.MODEL.contains("Emulator")
         || Build.MODEL.contains("Android SDK built for x86")
         || Build.MANUFACTURER.contains("Genymotion")
         || Build.HARDWARE.equals("goldfish")
         || Build.HARDWARE.equals("ranchu")
         || Build.PRODUCT.equals("sdk")
         || Build.PRODUCT.equals("google_sdk")
         || Build.PRODUCT.equals("sdk_x86")
         || Build.PRODUCT.equals("vbox86p"));
}
```

**Détection Frida — dans libsnake.so (natif) :**
- Scan de `/proc/self/maps` pour "frida" / "gadget"
- Vérification des ports 27042 et 27047 (ports par défaut de frida-server)
- Inspection de `/proc/self/fd` pour sockets Frida

#### 1.4 — Version SnakeYAML vulnérable

Dans `build.gradle` (visible via jadx → `resources/`) :
```groovy
implementation 'org.yaml:snakeyaml:1.33'
// CVE-2022-1471 — désérialisation arbitraire de classes Java
// Corrigé dans SnakeYAML 2.0+
```

**✅ Checkpoint Étape 1 :**
- [x] Flux `Intent SNAKE=BigBoss → lecture YAML → yaml.load() → BigBoss()` identifié
- [x] Classe `BigBoss` avec `stringFromJNI()` et condition `"Snaaaaaaaaaaaaaake"` trouvée
- [x] 3 mécanismes de protection identifiés : isRooted(), isEmulator(), isFridaDetected()
- [x] SnakeYAML 1.33 confirmé — CVE-2022-1471 applicable

---

### Étape 2 — Patch Smali : bypasser les détections Root / Emulator / Frida

**Objectif :** Modifier le bytecode Smali pour que les fonctions de détection retournent toujours `false`.

#### 2.1 — Décompilation avec apktool

```bash
apktool d snake.apk -o snake_smali
cd snake_smali/smali/com/pwnsec/snake/
```
```
I: Using Apktool 2.9.3 on snake.apk
I: Baksmaling classes.dex...
I: Copying assets and libs...
I: Done.
```

**Fichiers Smali identifiés à patcher :**
```
snake_smali/smali/com/pwnsec/snake/
├── MainActivity.smali
├── SecurityChecks.smali    ← isRooted() + isEmulator()
├── BigBoss.smali
└── NativeLib.smali         ← isFridaDetected()
```

#### 2.2 — Patch de isRooted() dans SecurityChecks.smali

**Avant patch — méthode `isRooted()` :**
```smali
.method public static isRooted()Z
    .locals 3

    const-string v0, "test-keys"
    invoke-static {}, Landroid/os/Build;->TAGS:Ljava/lang/String;
    ...
    # Retourne true si root détecté

    const/4 v0, 0x1   # return true
    return v0

:root_not_found
    const/4 v0, 0x0   # return false
    return v0
.end method
```

**Après patch — forcer le retour `false` :**
```smali
.method public static isRooted()Z
    .locals 1

    # Patch : toujours retourner false (0)
    const/4 v0, 0x0
    return v0
.end method
```

#### 2.3 — Patch de isEmulator() dans SecurityChecks.smali

**Avant patch :**
```smali
.method public static isEmulator()Z
    .locals 2

    const-string v0, "generic"
    invoke-virtual {v1, v0}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v0
    if-nez v0, :emulator_detected
    ...

:emulator_detected
    const/4 v0, 0x1
    return v0

:not_emulator
    const/4 v0, 0x0
    return v0
.end method
```

**Après patch :**
```smali
.method public static isEmulator()Z
    .locals 1

    # Patch : toujours retourner false (0) — ignorer toutes les vérifications
    const/4 v0, 0x0
    return v0
.end method
```

#### 2.4 — Patch de isFridaDetected() dans NativeLib.smali

La détection Frida est dans la librairie native `libsnake.so` — mais l'appel Java passe par `NativeLib.isFridaDetected()`. On peut patcher la méthode Java wrapper pour qu'elle retourne toujours `false` sans toucher au binaire natif.

```smali
.method public static isFridaDetected()Z
    .locals 1

    # Patch : toujours retourner false — court-circuite l'appel natif
    const/4 v0, 0x0
    return v0
.end method
```

#### 2.5 — Patch alternatif : méthode goto dans MainActivity.smali

Si les patches des méthodes individuelles ne suffisent pas, on peut aussi bypasser les conditions directement dans `MainActivity.smali` en remplaçant les sauts conditionnels :

**Avant :**
```smali
# if isRooted() → goto :error
invoke-static {}, Lcom/pwnsec/snake/SecurityChecks;->isRooted()Z
move-result v0
if-nez v0, :cond_error    # si true → erreur
```

**Après :**
```smali
# Patch : sauter directement au flux normal, ignorer le résultat
invoke-static {}, Lcom/pwnsec/snake/SecurityChecks;->isRooted()Z
move-result v0
# if-nez v0, :cond_error  ← ligne commentée / supprimée
goto :cond_continue        # toujours continuer
```

**✅ Checkpoint Étape 2 :**
- [x] `SecurityChecks.smali` — `isRooted()` patchée → retourne `0` (false)
- [x] `SecurityChecks.smali` — `isEmulator()` patchée → retourne `0` (false)
- [x] `NativeLib.smali` — `isFridaDetected()` patchée → retourne `0` (false)
- [x] Backups des fichiers originaux conservés

---

### Étape 3 — Reconstruction, signature et installation de l'APK patché

**Recompilation :**

```bash
apktool b snake_smali -o snake_patched.apk
```
```
I: Using Apktool 2.9.3
I: Checking whether sources has changed...
I: Smaling smali folder into classes.dex...
I: Building resources...
I: Building apk file...
I: Built apk into: snake_patched.apk
```

**Signature avec le keystore de debug Android :**

```powershell
# Windows — utiliser %USERPROFILE% pour le chemin du keystore
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" snake_patched.apk
```
```
Keystore password for signer #1: android
```

**Vérification de l'appareil connecté :**

```bash
adb devices
```
```
List of devices attached
emulator-5554   device
```

**Désinstallation de l'ancienne version et installation du patché :**

```bash
adb uninstall com.pwnsec.snake
adb install -r snake_patched.apk
```
```
Success
Success
```

**Vérification de l'architecture :**

```bash
adb shell getprop ro.product.cpu.abi
```
```
x86
```

**Accordez les permissions stockage :**

```bash
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
adb shell pm grant com.pwnsec.snake android.permission.WRITE_EXTERNAL_STORAGE
```

**Test de lancement — l'app ne doit plus se fermer :**

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity
```
```
Starting: Intent { cmp=com.pwnsec.snake/.MainActivity }
```
→ L'application reste ouverte ✅ — les protections sont bypassées.

**✅ Checkpoint Étape 3 :**
- [x] `snake_patched.apk` recompilé et signé
- [x] Installé sur `emulator-5554`
- [x] L'app ne se ferme plus au démarrage — patch confirmé
- [x] Permissions stockage accordées

---

### Étape 4 — Création du payload YAML (CVE-2022-1471)

**Objectif :** Créer le fichier YAML qui force l'instanciation de `BigBoss` avec le paramètre `"Snaaaaaaaaaaaaaake"` via la désérialisation unsafe de SnakeYAML 1.33.

#### 4.1 — Créer le dossier sur le stockage externe

```bash
adb shell mkdir -p /sdcard/Snake
```

#### 4.2 — Contenu du fichier Skull_Face.yml (payload CVE-2022-1471)

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

**Explication détaillée du payload :**

| Élément | Rôle |
|---------|------|
| `!!com.pwnsec.snake.BigBoss` | **Global tag YAML** — demande à SnakeYAML d'instancier directement la classe Java `BigBoss` via son constructeur. Comportement **unsafe** autorisé dans SnakeYAML < 2.0 |
| `["Snaaaaaaaaaaaaaake"]` | Tableau passé au constructeur `BigBoss(String input)`. La chaîne exacte `"Snaaaaaaaaaaaaaake"` satisfait le check `if ("Snaaaaaaaaaaaaaake".equals(input))` |
| **CVE-2022-1471** | La vulnérabilité permet la désérialisation arbitraire de classes Java avec `new Yaml()` et `.load()` sans `SafeConstructor` — corrigée dans SnakeYAML 2.0+ |

**Chaîne d'exécution déclenchée :**
```
yaml.load(content)
  → SnakeYAML détecte le tag !!com.pwnsec.snake.BigBoss
  → Instancie new BigBoss("Snaaaaaaaaaaaaaake")
  → Constructeur appelle Bigboss("Snaaaaaaaaaaaaaake")
  → "Snaaaaaaaaaaaaaake".equals(input) == true
  → stringFromJNI() appelée → flag généré
  → Log.d("SNAKE_FLAG", flag) → visible dans logcat
```

#### 4.3 — Transfert du fichier sur l'appareil

```bash
# Créer le fichier localement
echo '!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]' > Skull_Face.yml

# Transférer sur l'appareil
adb push Skull_Face.yml /sdcard/Snake/Skull_Face.yml
```
```
Skull_Face.yml: 1 file pushed, 0 skipped. 2.1 MB/s (52 bytes in 0.000s)
```

**Vérification :**

```bash
adb shell cat /sdcard/Snake/Skull_Face.yml
```
```
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```
✅ Fichier correctement placé.

**✅ Checkpoint Étape 4 :**
- [x] Dossier `/sdcard/Snake/` créé
- [x] `Skull_Face.yml` avec payload CVE-2022-1471 transféré
- [x] Contenu vérifié : `!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]`

---

### Étape 5 — Lancement de l'application avec l'Intent approprié

**Objectif :** Déclencher le flux caché en passant l'extra Intent `SNAKE=BigBoss` qui active la lecture et le parsing du fichier YAML.

```bash
adb shell am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
```
```
Starting: Intent { cmp=com.pwnsec.snake/.MainActivity (has extras) }
```

**Explication de la commande :**

| Argument | Rôle |
|----------|------|
| `am start` | Lance une Activity via ADB (Activity Manager) |
| `-n com.pwnsec.snake/.MainActivity` | Spécifie le composant : package + classe Activity |
| `-e SNAKE BigBoss` | Ajoute un extra String à l'Intent : clé=`SNAKE`, valeur=`BigBoss` |

**Ce qui se passe dans l'application :**
```
getIntent().getStringExtra("SNAKE")
  → "BigBoss" ← satisfait la condition
  → Lecture de /sdcard/Snake/Skull_Face.yml
  → new Yaml().load(content) ← exploitation CVE-2022-1471
  → new BigBoss("Snaaaaaaaaaaaaaake")
  → stringFromJNI() → Log.d("SNAKE_FLAG", flag)
```

**✅ Checkpoint Étape 5 :**
- [x] Intent lancé avec `-e SNAKE BigBoss`
- [x] L'application démarre et traite l'Intent sans se fermer
- [x] Le flux caché est déclenché

---

### Étape 6 — Récupération du flag via logcat

**Objectif :** Capturer le flag depuis les logs Android générés par `stringFromJNI()`.

**Commandes de filtrage :**

```bash
# Filtre précis sur le tag PWNSEC
adb logcat | grep -i "PWNSEC"
```

```bash
# Filtre sur le tag SNAKE_FLAG
adb logcat | grep -i "SNAKE_FLAG"
```

```bash
# Filtre large sur tout ce qui concerne snake
adb logcat | grep -i "snake"
```

**Sortie logcat obtenue :**

```
06-06 16:42:31.847  1247  1247 D SNAKE_FLAG: PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
06-06 16:42:31.848  1247  1247 I PWNSEC: PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

**✅ Checkpoint Étape 6 :**
- [x] Flag visible dans logcat sous les tags `SNAKE_FLAG` et `PWNSEC`
- [x] Flag récupéré avec succès

---

## 🚩 Flag

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

---

## 🔍 Analyse de sécurité

### Résumé des techniques utilisées

| Étape | Technique | Difficulté |
|-------|-----------|-----------|
| Analyse statique | jadx-GUI — décompilation Java | ⭐⭐ |
| Identification BigBoss | Lecture du code décompilé | ⭐⭐ |
| Patch Smali | apktool + modification bytecode | ⭐⭐⭐ |
| Exploitation CVE-2022-1471 | Payload YAML global tag | ⭐⭐⭐ |
| Intent ADB | am start avec extra | ⭐⭐ |
| Récupération logcat | grep sur tags | ⭐ |

### Vulnérabilités identifiées

| # | Vulnérabilité | Localisation | Sévérité | CVE / MASVS |
|---|--------------|-------------|----------|-------------|
| 1 | Désérialisation unsafe SnakeYAML | `MainActivity.java` — `new Yaml().load()` | 🔴 Critique | CVE-2022-1471 |
| 2 | Classe `BigBoss` avec logique sensible dans l'APK | `BigBoss.java` | 🔴 Critique | MASVS-CODE-1 |
| 3 | Protections anti-debug en Java bypassables par patch | `SecurityChecks.java` | 🟠 Élevé | MASVS-RESILIENCE-1 |
| 4 | Flag imprimé dans logcat en clair | `BigBoss.java` — `Log.d()` | 🟠 Élevé | MASVS-CODE-1 |
| 5 | Lecture de fichier depuis stockage externe non sécurisé | `MainActivity.java` | 🟡 Moyen | MASVS-STORAGE-2 |
| 6 | Paramètre magique `"Snaaaaaaaaaaaaaake"` dans le code | `BigBoss.java` | 🟡 Moyen | MASVS-CODE-1 |

### Explication de CVE-2022-1471

SnakeYAML ≤ 1.33 permet l'utilisation de **global tags** (`!!classe.java`) qui forcent l'instanciation de n'importe quelle classe Java disponible dans le classpath, en appelant son constructeur avec les paramètres fournis. C'est équivalent à une **exécution de code arbitraire** si la classe instanciée réalise des actions sensibles (ici : charger une lib native et appeler une méthode JNI).

**Correctif :** utiliser `SafeConstructor` ou migrer vers SnakeYAML 2.0+ :
```java
// Version vulnérable
Yaml yaml = new Yaml();

// Version corrigée
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
```

### Pourquoi Frida ne fonctionnait pas ici

Contrairement au Lab 18 (FireStorm), la détection Frida de Snake est implémentée **dans le code natif** (`libsnake.so`) — elle scanne `/proc/self/maps` et vérifie les ports 27042/27047 avant que Frida puisse injecter ses hooks. C'est pourquoi le **patch Smali statique** était la seule approche viable sans modifier le binaire `.so`.

### Ce qu'un développeur défensif aurait dû faire

```
1. Remplacer new Yaml() par new Yaml(new SafeConstructor(new LoaderOptions()))
   → Empêche CVE-2022-1471 — SnakeYAML ne peut plus instancier des classes arbitraires

2. Ne jamais lire de fichiers depuis le stockage externe sans validation stricte
   → Utiliser le stockage interne ou valider le contenu avant parsing

3. Ne pas inclure BigBoss dans l'APK de production
   → La logique du flag devrait être côté serveur

4. Utiliser ProGuard/R8 pour l'obfuscation
   → Rend le reverse engineering et la découverte de BigBoss plus difficile

5. Implémenter les protections anti-tamper côté natif uniquement
   → Les protections Java/Smali sont trivialement bypassables par apktool
```

---

## 📚 Références

- [CVE-2022-1471 — SnakeYAML Deserialization](https://nvd.nist.gov/vuln/detail/CVE-2022-1471)
- [SnakeYAML 2.0 — SafeConstructor](https://bitbucket.org/snakeyaml/snakeyaml/wiki/CVE-2022-1471)
- [apktool — Documentation](https://apktool.org/docs/install)
- [jadx — Android Decompiler](https://github.com/skylot/jadx)
- [ADB — Activity Manager](https://developer.android.com/tools/adb#am)
- [OWASP MASTG — Testing Resilience](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE-1/)
- [OWASP MASVS — MASVS-RESILIENCE](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/)
- [Android Logcat](https://developer.android.com/tools/logcat)

---

> **Auteur :** Zakaria Aouinati  
> **GitHub :** [@zkrmyeyes](https://github.com/zkrmyeyes)  
> **Date :** 06 juin 2026  
> **Cours :** Sécurité des applications mobiles  
> **Institution :** ENSA

---

*Ce rapport a été produit dans un cadre pédagogique, sur un challenge CTF autorisé (Snake — PwnSec CTF 2024 Mobile Hard). Toute reproduction sur des applications réelles non autorisées est illégale et contraire à l'éthique.*
"""Test de mémoire (V0.3) : après `deverrouiller`, le secret et le mot de passe maître ne doivent plus se
trouver dans la mémoire du processus ; et la mémoire du binaire normal est fermée aux autres processus.

Utilisé par : Piotr et la CI, DANS le conteneur des outils (il lit /proc et construit avec cargo) :
    scripts/conteneur.sh python3 -I scripts/test-memoire.py
Ne touche ni au vrai coffre ni à /run/user : coffre fictif sous /tmp, dossier des secrets sous /dev/shm,
mot de passe et secret tirés au hasard à chaque lancement, le tout effacé à la fin.

Étapes (une ligne de sortie par contrôle) :
  a. construit le binaire de contrôle (feature `point-de-controle`, dossier de build `target/memoire`) et
     le binaire normal ;
  b. crée un coffre de test (réglages d'essai) avec un secret MARQUEUR tiré au hasard ;
  c. lance `deverrouiller` : il dépose les secrets, libère tout, puis s'arrête lui-même (SIGSTOP) ; le
     script lit alors toute sa mémoire lisible (/proc/<pid>/maps et /proc/<pid>/mem). Deux fois : mot de
     passe donné par l'entrée standard (`--mot-de-passe-stdin`), puis tapé dans un pseudo-terminal (le
     chemin réel : `coffre` lit /dev/tty lui-même, sans écho) ;
  d. ATTENDU : le marqueur ABSENT, le mot de passe maître ABSENT, dans les deux cas ;
  e. auto-contrôle : même chose avec l'effacement de `Secret` neutralisé dans src/secret.rs ; le marqueur
     doit alors être TROUVÉ (preuve que le test sait voir), puis secret.rs est remis à l'identique ;
  f. mémoire fermée : le binaire NORMAL, en attente du mot de passe, refuse qu'on ouvre /proc/<pid>/mem.
Code de sortie : 0 si tout est conforme, 1 sinon.

La mutation « `PR_SET_DUMPABLE` retiré » (scripts/mutations_commandes.py) est attrapée par `cargo test`
(test `la_memoire_du_processus_est_fermee_aux_autres_processus`, la même vérification que f) ; f la
vérifie ici une seconde fois, avec le témoin de l'étape c : la mémoire du binaire de contrôle, qui n'appelle
pas `prctl`, s'ouvre, elle. Le refus de f vient donc bien de `prctl`.

Comment on cherche : la valeur est cherchée par morceaux de 16 octets (tous ceux de sa partie tirée au
hasard). Quand un bloc de mémoire est libéré, l'allocateur (glibc) écrit ses propres pointeurs sur ses 16
premiers octets : chercher la valeur entière manquerait une copie dont seul le début a été écrasé.
Pourquoi des valeurs LONGUES (`ALEATOIRE` caractères tirés au hasard) : une saisie qui grandit par
réallocations (8, 16, 32, 64, 128 octets…) laisse derrière elle des blocs libérés sans être effacés ; une
valeur courte tiendrait dans le premier bloc et ne laisserait aucune copie à trouver. Avec 96 caractères,
la saisie passe par toutes ces tailles.
"""

import fcntl
import os
import pathlib
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time

RACINE = pathlib.Path(__file__).resolve().parent.parent
BINAIRE_CONTROLE = RACINE / "target" / "memoire" / "debug" / "coffre"
BINAIRE_NORMAL = RACINE / "target" / "debug" / "coffre"

# La mutation de l'auto-contrôle (e) : `Secret` n'écrit plus de zéros sur sa valeur à la libération.
SECRET_RS = RACINE / "src" / "secret.rs"
EFFACEMENT = "self.0.zeroize();"
SANS_EFFACEMENT = "let _ = &mut self.0; // MUTATION de scripts/test-memoire.py"

MORCEAU = 16  # octets ; 16 caractères hexadécimaux tirés au hasard = 64 bits, aucune fausse alerte possible
ALEATOIRE = 96  # caractères hexadécimaux tirés au hasard, dans le mot de passe et dans le marqueur

resultats = []  # (conforme, texte), une entrée par contrôle


def controle(conforme, texte):
    """Note et affiche un contrôle : `OK` ou `ÉCHEC`, puis le texte."""
    resultats.append(conforme)
    print(f"{'OK   ' if conforme else 'ÉCHEC'} {texte}", flush=True)


def construire(normal=True):
    """(a) Construit le binaire de contrôle et, si `normal`, le binaire normal. Le binaire de contrôle a
    son propre dossier de build : il ne remplace pas celui de `cargo test`. Sortie de cargo masquée (la
    construction mutée de l'étape e avertit d'un import inutile), sauf en cas d'échec."""
    for arguments in (
        ["--features", "point-de-controle", "--target-dir", "target/memoire"],
        [] if normal else None,
    ):
        if arguments is None:
            continue
        # `--locked` : Cargo.lock n'est jamais modifié en silence.
        r = subprocess.run(["cargo", "build", "--locked", "--quiet", *arguments], cwd=RACINE, capture_output=True)
        if r.returncode != 0:
            sys.stderr.write(r.stderr.decode(errors="replace"))
            sys.exit(f"ÉCHEC cargo build {' '.join(arguments)}")


def lancer(binaire, arguments, entree, env):
    """Lance `coffre --mot-de-passe-stdin <arguments>` jusqu'au bout ; rend (code, stderr)."""
    r = subprocess.run(
        [str(binaire), "--mot-de-passe-stdin", *arguments],
        input=entree.encode(),
        env=env,
        capture_output=True,
        timeout=60,
    )
    return r.returncode, r.stderr.decode(errors="replace")


def attendre_l_arret(processus):
    """Attend que le processus soit arrêté (état `T` dans /proc/<pid>/stat) ; rend False s'il se termine
    avant ou si rien ne se passe en 60 s."""
    fin = time.monotonic() + 60
    while time.monotonic() < fin:
        if processus.poll() is not None:
            return False
        # /proc/<pid>/stat : `pid (nom) état …` ; le nom peut contenir des espaces, d'où la coupe sur `)`.
        stat = pathlib.Path(f"/proc/{processus.pid}/stat").read_text()
        if stat.rsplit(")", 1)[1].split()[0] == "T":
            return True
        time.sleep(0.05)
    return False


def lire_la_memoire(pid):
    """Lit toutes les régions lisibles de la mémoire du processus. Rend une liste de (nom, octets).
    /proc/<pid>/maps décrit les régions (`début-fin droits … chemin`) ; /proc/<pid>/mem donne leur
    contenu, à l'adresse même. Une région illisible malgré son `r` ([vvar], [vsyscall]…) est sautée."""
    regions = []
    with open(f"/proc/{pid}/maps") as carte, open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        for ligne in carte:
            champs = ligne.split()
            debut, fin = (int(x, 16) for x in champs[0].split("-"))
            if "r" not in champs[1]:
                continue
            nom = champs[5] if len(champs) > 5 else "[anonyme]"
            try:
                mem.seek(debut)
                regions.append((nom, mem.read(fin - debut)))
            except (OSError, OverflowError, ValueError):
                pass
    return regions


def morceaux(aleatoire):
    """Tous les morceaux de `MORCEAU` octets de la partie tirée au hasard."""
    o = aleatoire.encode()
    return [o[i : i + MORCEAU] for i in range(len(o) - MORCEAU + 1)]


def trouve(regions, aleatoire):
    """Les noms des régions qui contiennent au moins un morceau de la valeur (liste vide : absente)."""
    cherches = morceaux(aleatoire)
    return sorted({nom for nom, octets in regions if any(m in octets for m in cherches)})


def lancer_par_l_entree_standard(env, mdp):
    """Lance `deverrouiller --mot-de-passe-stdin` : le mot de passe arrive par un tube."""
    processus = subprocess.Popen(
        [str(BINAIRE_CONTROLE), "--mot-de-passe-stdin", "deverrouiller"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    processus.stdin.write(f"{mdp}\n".encode())
    processus.stdin.close()
    return processus


def lancer_au_terminal(env, mdp):
    """Lance `deverrouiller` SANS option : le mot de passe est tapé au terminal (le chemin de Piotr).
    `os.openpty` crée un pseudo-terminal ; `start_new_session` (setsid) puis l'ioctl `TIOCSCTTY` en font le
    terminal de contrôle du processus : c'est lui que `coffre` ouvre (/dev/tty)."""
    maitre, esclave = os.openpty()
    processus = subprocess.Popen(
        [str(BINAIRE_CONTROLE), "deverrouiller"],
        stdin=esclave,
        stdout=esclave,
        stderr=esclave,
        start_new_session=True,
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        env=env,
    )
    os.close(esclave)
    os.read(maitre, 1024)  # attend la question : `coffre` a coupé l'écho et lit
    os.write(maitre, f"{mdp}\r".encode())  # Entrée au clavier = `\r`
    # Le maître reste ouvert jusqu'à la fin du processus (sinon le terminal disparaît sous lui).
    processus.maitre = maitre
    return processus


def deverrouiller_et_lire(env, mdp, aleatoire_marqueur, aleatoire_mdp, xdg, lancement):
    """(c) Lance `deverrouiller` avec le binaire de contrôle (`lancement` : par l'entrée standard ou au
    terminal), attend son arrêt, lit sa mémoire, le tue.
    Rend (régions du marqueur, régions du mot de passe, taille lue en octets), ou None s'il ne s'arrête
    pas au point de contrôle."""
    processus = lancement({**env, "XDG_RUNTIME_DIR": str(xdg)}, mdp)
    try:
        if not attendre_l_arret(processus):
            return None
        regions = lire_la_memoire(processus.pid)
    finally:
        processus.kill()  # SIGKILL : tue aussi un processus arrêté
        processus.wait()
        if hasattr(processus, "maitre"):
            os.close(processus.maitre)
    taille = sum(len(o) for _, o in regions)
    return trouve(regions, aleatoire_marqueur), trouve(regions, aleatoire_mdp), taille


def muter_secret_rs():
    """(e) Neutralise l'effacement de `Secret`. Rend les octets d'origine, pour `remettre_secret_rs`."""
    origine = SECRET_RS.read_bytes()
    texte = origine.decode()
    if texte.count(EFFACEMENT) != 1:
        sys.exit(f"ÉCHEC motif {EFFACEMENT!r} absent ou en double dans src/secret.rs")
    SECRET_RS.write_text(texte.replace(EFFACEMENT, SANS_EFFACEMENT))
    return origine


def remettre_secret_rs(origine):
    """Remet src/secret.rs à l'identique ; vérifié octet par octet (comme scripts/mutations.py)."""
    SECRET_RS.write_bytes(origine)
    return SECRET_RS.read_bytes() == origine


def memoire_fermee(env):
    """(f) Le binaire NORMAL, bloqué sur la première question (le tube d'entrée reste ouvert) : ouvrir sa
    mémoire doit être refusé. Rend le texte du résultat, et si c'est conforme."""
    processus = subprocess.Popen(
        [str(BINAIRE_NORMAL), "--mot-de-passe-stdin", "init"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        # La question arrive sur stderr : `prctl` est passé, le processus attend sa saisie.
        processus.stderr.readline()
        try:
            open(f"/proc/{processus.pid}/mem", "rb").close()
            return "ouverture de /proc/<pid>/mem ACCEPTÉE (PR_SET_DUMPABLE absent ?)", False
        except PermissionError:
            return "ouverture de /proc/<pid>/mem refusée (PermissionError)", True
    finally:
        processus.kill()
        processus.wait()


def main():
    construire()
    controle(True, "a. binaires construits (contrôle : feature point-de-controle ; normal)")

    # Valeurs FICTIVES, neuves à chaque lancement : rien ne peut être déjà en mémoire par hasard.
    # `token_hex(n)` rend 2n caractères hexadécimaux.
    aleatoire_mdp = secrets.token_hex(ALEATOIRE // 2)
    aleatoire_marqueur = secrets.token_hex(ALEATOIRE // 2)
    mdp = f"mdp-fictif-{aleatoire_mdp}"
    marqueur = f"MARQUEUR-{aleatoire_marqueur}"

    dossier = pathlib.Path(tempfile.mkdtemp(prefix="coffre-memoire-", dir="/tmp"))
    xdg = pathlib.Path(tempfile.mkdtemp(prefix="coffre-memoire-", dir="/dev/shm"))
    origine = None
    try:
        # Environnement minimal et explicite : rien hérité qui pointerait vers un vrai coffre.
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "COFFRE_FICHIER": str(dossier / "coffre.chiffre"),
            "COFFRE_PARAMETRES_ESSAI": "1",
        }
        code_init, _ = lancer(BINAIRE_NORMAL, ["init"], f"{mdp}\n{mdp}\n", env)
        code_ajout, _ = lancer(BINAIRE_NORMAL, ["ajouter", "marqueur"], f"{mdp}\n{marqueur}\n", env)
        controle(code_init == 0 and code_ajout == 0, "b. coffre de test créé, secret marqueur ajouté")

        for lancement, mode in (
            (lancer_par_l_entree_standard, "mot de passe par l'entrée standard"),
            (lancer_au_terminal, "mot de passe tapé au terminal, /dev/tty"),
        ):
            r = deverrouiller_et_lire(env, mdp, aleatoire_marqueur, aleatoire_mdp, xdg, lancement)
            depose = r is not None and (xdg / "coffre" / "marqueur").read_bytes() == marqueur.encode()
            controle(depose, f"c. deverrouiller arrêté au point de contrôle (état T), marqueur déposé ({mode})")
            if not depose:
                return
            regions_marqueur, regions_mdp, taille = r
            print(f"      mémoire lue : {taille // 1024} KiB")
            controle(not regions_marqueur, f"d. marqueur absent de la mémoire ({mode}) {regions_marqueur or ''}")
            controle(not regions_mdp, f"d. mot de passe maître absent de la mémoire ({mode}) {regions_mdp or ''}")
            shutil.rmtree(xdg / "coffre")

        origine = muter_secret_rs()
        try:
            construire(normal=False)
            r = deverrouiller_et_lire(env, mdp, aleatoire_marqueur, aleatoire_mdp, xdg, lancer_par_l_entree_standard)
        finally:
            remis = remettre_secret_rs(origine)
        controle(r is not None and bool(r[0]), f"e. auto-contrôle : sans effacement de Secret, le marqueur est TROUVÉ {r[0] if r else ''}")
        controle(remis, "e. src/secret.rs remis à l'identique (vérifié octet par octet)")

        texte, conforme = memoire_fermee({**env, "COFFRE_FICHIER": str(dossier / "autre.chiffre")})
        controle(conforme, f"f. mémoire fermée (binaire normal) : {texte}")
        print("      témoin : la mémoire du binaire de contrôle (sans prctl) s'ouvre, elle (étape c)")
    finally:
        if origine is not None and SECRET_RS.read_bytes() != origine:
            remettre_secret_rs(origine)
        shutil.rmtree(dossier, ignore_errors=True)
        shutil.rmtree(xdg, ignore_errors=True)

    bons = sum(resultats)
    print(f"\n{bons}/{len(resultats)} contrôles conformes")


if __name__ == "__main__":
    main()
    sys.exit(0 if resultats and all(resultats) else 1)

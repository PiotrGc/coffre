"""Mutations des commandes (`src/commandes.rs` et `src/main.rs`, V0.2 et V0.3).

Utilisé par : scripts/mutations.py, qui charge la liste `MUTATIONS` de chaque fichier `mutations_*.py`.
Ne lance rien tout seul. Format : (fichier, motif d'origine, remplacement, test qui doit échouer). Le motif
est présent une seule fois, sur une seule ligne, tel que `cargo fmt` l'écrit.

Non mutables utilement (aucun test ne peut les attraper, et c'est voulu) :
- le refus d'une valeur vide dans `ajouter` : `contenu::encoder` la refuse aussi (message moins clair) ;
- le refus d'un lien ou d'un dossier dans `lire_un_fichier` : `O_NOFOLLOW`, le contrôle `is_file` du
  descripteur puis la lecture échouent aussi (plusieurs protections pour une même règle) ; `O_NONBLOCK` et
  `is_file` sur le descripteur ne servent que si le fichier est remplacé pendant l'import (une course) ;
- les messages sur stderr (rappel d'`importer`, avertissement de `COFFRE_PARAMETRES_ESSAI`, swap) : leur
  présence est vérifiée par les tests, les retirer est une évidence à la relecture ;
- l'effacement du dossier quand `effacer` lui-même échoue après un dépôt raté (le message « lance coffre
  verrouiller ») : il faudrait un `effacer` qui échoue (voir mutations_tmpfs.py).
"""

MUTATIONS = [
    # --remplacer ignoré : un nom existant est refusé même avec l'option (deux endroits : la règle, et
    # l'option lue dans main.rs pour chacune des deux commandes)
    ("src/commandes.rs", "if self.entrees.contains_key(nom) && !remplacer {", "if self.entrees.contains_key(nom) {", "commandes : ajouter_un_nom_existant_exige_remplacer"),
    ("src/main.rs", "commandes::ajouter(saisie, nom, true)", "commandes::ajouter(saisie, nom, false)", "commandes : ajouter_un_nom_existant_exige_remplacer (main)"),
    ("src/main.rs", "commandes::generer(saisie, nom, true)", "commandes::generer(saisie, nom, false)", "commandes : generer_64_hexadecimaux_differents_jamais_affiches (main)"),
    # Confirmation du mot de passe ignorée, mot de passe vide accepté
    ("src/commandes.rs", "if *premier != *second {", "if false && *premier != *second {", "commandes : init_refuse_deux_saisies_differentes_ou_vides"),
    # Longueur minimale du mot de passe maître (décision de Piotr du 12/12/2026) : 11 caractères acceptés,
    # puis octets comptés à la place des caractères (11 « é » = 22 octets passeraient).
    ("src/commandes.rs", "if nombre_de_caracteres(&premier) < MOT_DE_PASSE_MIN {", "if nombre_de_caracteres(&premier) < MOT_DE_PASSE_MIN - 1 {", "commandes : init_exige_un_mot_de_passe_d_au_moins_12_caracteres (11 ASCII)"),
    ("src/commandes.rs", "|texte| texte.chars().count())", "|texte| texte.len())", "commandes : init_exige_un_mot_de_passe_d_au_moins_12_caracteres (11 é)"),
    # changer-mot-de-passe : l'ancien sel réutilisé au lieu d'un nouveau
    ("src/commandes.rs", "&crypto::nouveau_sel()?, &coffre.entrees)?;", "&coffre.entete.sel, &coffre.entrees)?;", "commandes : changer_mot_de_passe_change_le_sel_et_garde_le_contenu"),
    # importer : tout-ou-rien cassé (un fichier refusé est sauté, un nom déjà présent est écrasé)
    ("src/commandes.rs", "return Err(refus);", "drop(refus);", "commandes : importer_est_tout_ou_rien_sur_un_nom_invalide"),
    ("src/commandes.rs", "if coffre.entrees.contains_key(nom) {", "if false && coffre.entrees.contains_key(nom) {", "commandes : importer_est_tout_ou_rien_sur_un_nom_deja_present"),
    # generer : longueur changée (16 octets = 32 caractères au lieu de 64)
    ("src/commandes.rs", "pub const OCTETS_GENERES: usize = 32;", "pub const OCTETS_GENERES: usize = 16;", "commandes : generer_64_hexadecimaux_differents_jamais_affiches"),
    # supprimer d'un nom absent accepté en silence
    ("src/commandes.rs", "if coffre.entrees.remove(nom).is_none() {", "if coffre.entrees.remove(nom).is_some() && false {", "commandes : supprimer_un_nom_absent_echoue"),
    # La variable d'essai inversée : sans elle, on prendrait les réglages d'essai (64 MiB) pour un vrai coffre
    ("src/commandes.rs", 'if std::env::var_os("COFFRE_PARAMETRES_ESSAI").is_some() {', 'if std::env::var_os("COFFRE_PARAMETRES_ESSAI").is_none() {', "commandes : sans_la_variable_d_essai_les_reglages_sont_ceux_de_crypto"),
    # V0.3 : PR_SET_DUMPABLE à 1 au lieu de 0 (= retiré) : la mémoire redevient lisible par les autres
    # processus du compte. Vérifié aussi par scripts/test-memoire.py (contrôle f).
    ("src/main.rs", "let (non_vidable, inutilise): (libc::c_ulong, libc::c_ulong) = (0, 0);", "let (non_vidable, inutilise): (libc::c_ulong, libc::c_ulong) = (1, 0);", "commandes : la_memoire_du_processus_est_fermee_aux_autres_processus"),
    # Saisie au terminal : l'écho reste allumé, ou n'est pas remis après la saisie
    ("src/commandes.rs", "sans_echo.c_lflag &= !libc::ECHO;", "sans_echo.c_lflag &= !0;", "commandes : au_terminal_la_saisie_n_a_pas_d_echo_et_le_terminal_est_remis (écho)"),
    ("src/commandes.rs", "libc::tcsetattr(self.terminal.as_raw_fd(),", "libc::tcsetattr(-1,", "commandes : au_terminal_la_saisie_n_a_pas_d_echo_et_le_terminal_est_remis (remis)"),
    # La borne de la saisie (64 KiB) neutralisée : la valeur trop longue arrive jusqu'à `encoder`, dont le
    # message (« contenu du coffre abîmé ») est trompeur
    ("src/commandes.rs", "if ligne.len() == VALEUR_MAX {", "if ligne.len() == VALEUR_MAX + 1 {", "commandes : ajouter_refuse_clairement_une_valeur_de_plus_de_64_kib"),
    # Le contrôle « le coffre a changé » neutralisé : une commande concurrente est écrasée en silence
    ("src/commandes.rs", "if fichier::lire(&self.chemin)? != self.lu {", "if fichier::lire(&self.chemin)? != self.lu && false {", "commandes : une_commande_concurrente_n_est_pas_ecrasee"),
    # Dépôt raté en route : le dossier à moitié rempli n'est plus effacé
    ("src/commandes.rs", "if tmpfs::effacer(&dossier).is_err() {", "if false {", "commandes : un_depot_rate_en_route_ne_laisse_aucun_secret"),
    # Analyse de /proc/swaps faussée : zram compté comme un disque, ou l'en-tête pris pour un swap
    ("src/commandes.rs", '.any(|chemin| !chemin.starts_with("/dev/zram"))', '.any(|chemin| chemin.starts_with("/dev/zram"))', "commandes : swap_sur_disque_voit_une_partition_ou_un_fichier"),
    ("src/commandes.rs", ".skip(1) // l'en-tête", ".skip(0) // l'en-tête", "commandes : swap_sur_disque_ignore_zram_et_l_absence_de_swap"),
    # L'aide par `print!` : panique sur une sortie fermée
    ("src/main.rs", 'let _ = write!(io::stdout(), "{AIDE}");', 'print!("{AIDE}");', "commandes : l_aide_sur_une_sortie_fermee_ne_panique_pas"),
]

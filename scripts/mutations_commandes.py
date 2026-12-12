"""Mutations des commandes (`src/commandes.rs` et `src/main.rs`, V0.2 et V0.3).

Utilisé par : scripts/mutations.py, qui charge la liste `MUTATIONS` de chaque fichier `mutations_*.py`.
Ne lance rien tout seul. Format : (fichier, motif d'origine, remplacement, test qui doit échouer). Le motif
est présent une seule fois, sur une seule ligne, tel que `cargo fmt` l'écrit.

Non mutables utilement (aucun test ne peut les attraper, et c'est voulu) :
- le refus d'une valeur vide dans `ajouter` : `contenu::encoder` la refuse aussi (message moins clair) ;
- le refus d'un lien ou d'un dossier dans `lire_un_fichier` : `O_NOFOLLOW` puis la lecture échouent aussi
  (deux protections pour une même règle).
"""

MUTATIONS = [
    # --remplacer ignoré : un nom existant est refusé même avec l'option (deux endroits : la règle, et
    # l'option lue dans main.rs pour chacune des deux commandes)
    ("src/commandes.rs", "if self.entrees.contains_key(nom) && !remplacer {", "if self.entrees.contains_key(nom) {", "commandes : ajouter_un_nom_existant_exige_remplacer"),
    ("src/main.rs", "commandes::ajouter(saisie, nom, true)", "commandes::ajouter(saisie, nom, false)", "commandes : ajouter_un_nom_existant_exige_remplacer (main)"),
    ("src/main.rs", "commandes::generer(saisie, nom, true)", "commandes::generer(saisie, nom, false)", "commandes : generer_64_hexadecimaux_differents_jamais_affiches (main)"),
    # Confirmation du mot de passe ignorée, mot de passe vide accepté
    ("src/commandes.rs", "if *premier != *second {", "if false && *premier != *second {", "commandes : init_refuse_deux_saisies_differentes_ou_vides"),
    ("src/commandes.rs", "if premier.is_empty() {", "if premier.is_empty() && false {", "commandes : init_refuse_deux_saisies_differentes_ou_vides (vide)"),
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
]

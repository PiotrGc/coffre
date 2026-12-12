"""Mutations du module `src/fichier.rs` (lecture et écriture du coffre sur le disque, V0.2).

Utilisé par : scripts/mutations.py, qui charge la liste `MUTATIONS` ci-dessous et l'ajoute à la sienne.
Ne fait rien seul : pas de code, seulement des données.

Format : (fichier, motif d'origine, remplacement, test qui doit échouer). Le motif est présent une seule
fois, sur une seule ligne, tel qu'il est écrit après `cargo fmt`.

Non mutables utilement (aucun test ne peut les attraper) :
- `O_NONBLOCK` dans `lire` : un tube nommé (FIFO) est refusé de toute façon par `is_file` ; le drapeau
  n'évite que l'attente à l'ouverture, qu'un test ne verrait qu'en restant bloqué ;
- les deux `sync_all` (contenu du temporaire, puis dossier) : leur effet ne se voit qu'après une vraie
  coupure de courant ;
- `.take(TAILLE_MAX)` dans `lire` : il ne sert que si le fichier grossit entre la vérification de sa
  taille et sa lecture.
"""

MUTATIONS = [
    # chemin_depuis : D13, pas de chemin par défaut, chemin absolu obligatoire
    ("src/fichier.rs", "if chemin.as_os_str().is_empty() {", "if chemin.as_os_str().is_empty() && false {", "fichier : chemin_depuis_refuse_absent_vide_ou_relatif (vide)"),
    ("src/fichier.rs", "if chemin.is_relative() {", "if chemin.is_relative() && false {", "fichier : chemin_depuis_refuse_absent_vide_ou_relatif (relatif)"),
    # lire : lien, type, droits, taille
    ("src/fichier.rs", "Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {", "Err(e) if e.raw_os_error() == Some(-1) => {", "fichier : lire_refuse_un_lien_symbolique (message)"),
    ("src/fichier.rs", ".custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)", ".custom_flags(libc::O_NONBLOCK)", "fichier : lire_refuse_un_lien_symbolique (lien suivi)"),
    ("src/fichier.rs", "if !infos.is_file() {", "if !infos.is_file() && false {", "fichier : lire_refuse_un_dossier"),
    ("src/fichier.rs", "if infos.permissions().mode() & 0o777 != DROITS {", "if infos.permissions().mode() & 0o777 != DROITS && false {", "fichier : lire_refuse_des_droits_autres_que_600"),
    ("src/fichier.rs", "if infos.len() > TAILLE_MAX {", "if infos.len() > TAILLE_MAX + 1 {", "fichier : lire_refuse_un_coffre_plus_grand_que_la_borne"),
    ("src/fichier.rs", "if infos.len() > TAILLE_MAX {", "if infos.len() >= TAILLE_MAX {", "fichier : lire_refuse_un_coffre_plus_grand_que_la_borne (pile à la borne)"),
    # écriture : borne, temporaire, droits, atomicité (D14)
    ("src/fichier.rs", "if octets.len() as u64 > TAILLE_MAX {", "if octets.len() as u64 > TAILLE_MAX + 1 {", "fichier : ecrire_et_creer_refusent_un_coffre_trop_grand"),
    ("src/fichier.rs", ".create_new(true)", ".create(true)", "fichier : ecrire_ne_suit_pas_un_lien_pose_au_nom_du_temporaire"),
    ("src/fichier.rs", ".mode(DROITS)", ".mode(0o644)", "fichier : creer_produit_un_fichier_600_avec_le_contenu"),
    ("src/fichier.rs", "let _ = fs::remove_file(&temporaire);", "let _ = &temporaire;", "fichier : ecrire_sur_un_dossier_echoue_sans_rien_casser"),
    ("src/fichier.rs", "match fs::hard_link(temporaire, chemin) {", "match fs::rename(temporaire, chemin) {", "fichier : creer_refuse_un_coffre_existant_et_le_laisse_intact"),
    ("src/fichier.rs", "Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {", "Err(e) if e.kind() == io::ErrorKind::NotFound => {", "fichier : creer_refuse_un_coffre_existant_et_le_laisse_intact (message)"),
    ("src/fichier.rs", "    deposer(chemin, octets, true)", "    deposer(chemin, octets, false)", "fichier : ecrire_remplace_le_contenu_en_gardant_600"),
]

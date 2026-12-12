"""Mutations du module `src/tmpfs.rs` (les secrets déposés dans un tmpfs, décisions D15 et D16).

Utilisé par : scripts/mutations.py, qui charge la liste `MUTATIONS` de chaque fichier `mutations_*.py`.
Ne lance rien tout seul. Format : (fichier, motif d'origine, remplacement, test qui doit échouer).

L'écrasement par des zéros ne s'observe plus une fois le fichier supprimé par son nom ; il s'observe
encore par un descripteur ouvert AVANT (comme un conteneur déjà lancé) : c'est ce que fait
`deposer_ecrase_l_ancienne_valeur_remplacee`.

Non mutables utilement (aucun test ne peut les attraper, et c'est voulu) :
- `effacer` qui garde la PREMIÈRE erreur et continue (`premiere.get_or_insert(e)` → `return Err(e)`) : il
  faudrait une entrée impossible à retirer ; les tests tournent en root dans le conteneur, où toute
  suppression réussit (pas de montage, pas d'attribut immuable possibles). Ce qui s'observe, c'est que
  chaque GENRE d'entrée est retiré (dossier, lien) : mutations ci-dessous ;
- le `remove_file` d'un `.nom.ancien` après un `rename` raté : il faudrait un `rename` qui échoue après un
  `hard_link` réussi.
"""

MUTATIONS = [
    # dossier_depuis : un chemin relatif ou vide est refusé
    ("src/tmpfs.rs", "if !base.is_absolute() {", "if !base.is_absolute() && false {", "tmpfs : dossier_depuis_refuse_absente_vide_ou_relative"),
    # D15 : jamais un secret sur un vrai disque
    ("src/tmpfs.rs", "if !est_un_tmpfs(parent)? {", "if !est_un_tmpfs(parent)? && false {", "tmpfs : deposer_refuse_hors_tmpfs_sans_rien_creer"),
    ("src/tmpfs.rs", "Ok(infos.f_type == libc::TMPFS_MAGIC)", "Ok(infos.f_type != libc::TMPFS_MAGIC)", "tmpfs : deposer_ecrit_un_fichier_par_secret"),
    # D15 : droits du dossier et des fichiers
    ("src/tmpfs.rs", "const DROITS_DOSSIER: u32 = 0o700;", "const DROITS_DOSSIER: u32 = 0o755;", "tmpfs : deposer_remet_le_dossier_en_700"),
    ("src/tmpfs.rs", "const DROITS_FICHIER: u32 = 0o644;", "const DROITS_FICHIER: u32 = 0o600;", "tmpfs : deposer_ecrit_un_fichier_par_secret"),
    # Liens symboliques et contenu inattendu refusés
    ("src/tmpfs.rs", "if !existant.is_dir() {", "if !existant.is_dir() && false {", "tmpfs : deposer_refuse_un_lien_symbolique"),
    ("src/tmpfs.rs", "if !infos.is_dir() {", "if !infos.is_dir() && false {", "tmpfs : effacer_refuse_un_lien_symbolique_sans_toucher_la_cible"),
    ("src/tmpfs.rs", "if !genre.is_file() {", "if !genre.is_file() && false {", "tmpfs : deposer_refuse_un_sous_dossier_inattendu"),
    # D5 : noms revalidés avant de devenir des noms de fichiers
    ("src/tmpfs.rs", "        nom::valider(nom)?;\n", "        let _ = nom::valider(nom);\n", "tmpfs : deposer_revalide_les_noms"),
    # D16 : un secret retiré ne survit pas
    ("src/tmpfs.rs", "if !garder {", "if !garder && false {", "tmpfs : deposer_retire_les_secrets_disparus_et_met_a_jour"),
    ("src/tmpfs.rs", "fs::remove_file(chemin).map_err(echec)", "fs::metadata(chemin).map(|_| ()).map_err(echec)", "tmpfs : effacer_ne_laisse_rien"),
    # verrouiller : le dossier disparaît
    ("src/tmpfs.rs", "fs::remove_dir(dossier).map_err(", "fs::metadata(dossier).map(|_| ()).map_err(", "tmpfs : effacer_ne_laisse_rien"),
    # verrouiller ne s'arrête pas au premier imprévu : un dossier (Docker) et un lien sont retirés aussi
    ("src/tmpfs.rs", "} else if genre.is_dir() {", "} else if genre.is_dir() && false {", "tmpfs : effacer_traite_chaque_entree_meme_inattendue (dossier)"),
    ("src/tmpfs.rs", "fs::remove_file(&chemin).map_err(echec)", "Ok(())", "tmpfs : effacer_traite_chaque_entree_meme_inattendue (lien)"),
    # Les zéros eux-mêmes (pour tout fichier effacé), et l'ancienne valeur après un remplacement
    ("src/tmpfs.rs", "io::copy(&mut io::repeat(0).take(longueur), &mut fichier)?;", "let _ = longueur;", "tmpfs : deposer_ecrase_l_ancienne_valeur_remplacee (zéros)"),
    ("src/tmpfs.rs", "ecraser_puis_supprimer(&ancien)?;", "fs::remove_file(&ancien).map_err(echec)?;", "tmpfs : deposer_ecrase_l_ancienne_valeur_remplacee (ancien non écrasé)"),
    ("src/tmpfs.rs", "Ok(()) => true,", "Ok(()) => false,", "tmpfs : deposer_ecrase_l_ancienne_valeur_remplacee (.a.ancien laissé)"),
    # Une écriture ratée ne laisse pas son temporaire
    ("src/tmpfs.rs", "let _ = ecraser_puis_supprimer(&temporaire);", "let _ = &temporaire;", "tmpfs : une_ecriture_ratee_ne_laisse_pas_de_temporaire"),
    # Le dossier lui-même revérifié : un point de montage d'un autre système de fichiers est refusé
    ("src/tmpfs.rs", "if !est_un_tmpfs(dossier)? {", "if !est_un_tmpfs(dossier)? && false {", "tmpfs : deposer_refuse_un_dossier_monte_qui_n_est_pas_un_tmpfs"),
]

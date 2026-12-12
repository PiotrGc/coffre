//! Le chiffrement du coffre (V0.1) : Argon2id transforme le mot de passe maître en clé, puis
//! XChaCha20-Poly1305 chiffre la liste des secrets avec cette clé.
//! Utilisé par : les commandes (`commandes.rs`) : `ouvrir` pour lire un coffre, `chiffrer` pour l'écrire,
//! `nouveau_sel` puis `deriver` pour en créer un, `octets_au_hasard` pour `generer`.
//! Ne lit ni n'écrit aucun fichier (c'est `fichier.rs`), ne demande pas le mot de passe (c'est `main.rs`) :
//! il transforme des octets en octets.
//!
//! Le fichier produit : `en-tête (59 octets, en clair) | texte chiffré | tag (16 octets)`.
//! L'en-tête n'est pas secret mais il est AUTHENTIFIÉ : il est passé au chiffrement comme « données
//! associées » (AAD, Associated Data). Le tag couvre alors l'en-tête ET le texte chiffré : modifier un seul
//! octet de l'un ou de l'autre fait échouer le déchiffrement.

use std::fmt;
use std::io::ErrorKind;

// `argon2` (RustCrypto, 0.6.0) : la dérivation de clé de la RFC 9106.
use argon2::{Algorithm, Argon2, Params, Version};
// `chacha20poly1305` (RustCrypto, 0.11.0). Ses traits viennent de la crate `aead`, qu'elle réexporte :
//   `KeyInit` : créer le chiffreur depuis une clé ; `Aead` : `encrypt` / `decrypt` ;
//   `Payload` : un message accompagné de ses données associées ;
//   `Generate` : tirer une valeur au hasard depuis le hasard du système (feature `getrandom`, par défaut).
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::contenu::{self, Entrees};
use crate::entete::{Entete, Parametres, TAILLE, TAILLE_NONCE, TAILLE_SEL};
use crate::erreur::Erreur;

/// 32 octets (256 bits) : la taille de clé de XChaCha20-Poly1305 (celle de ChaCha20, RFC 8439 section 2.3).
pub const TAILLE_CLE: usize = 32;
/// 16 octets (128 bits) : la taille du tag de Poly1305 (RFC 8439 section 2.5), placé en fin de fichier.
pub const TAILLE_TAG: usize = 16;

/// Les réglages d'Argon2id des nouveaux coffres (décision D6).
///
/// Plancher : le réglage « SECOND RECOMMENDED » de la RFC 9106 (section 4) : m = 64 MiB, t = 3, p = 4.
/// Choix : 2 GiB, 2 passes, 4 voies. C'est le « FIRST RECOMMENDED » de la RFC (2 GiB, t = 1, p = 4) avec
/// une passe de plus. Mesuré le 12/12/2026 (`mesurer_argon2`, build --release, i5-12400F, 12 cœurs) :
///   64 MiB t=3 : 0,08 s | 256 MiB t=3 : 0,35 s | 512 MiB t=2 : 0,48 s | 1 GiB t=1 : 0,51 s
///   1 GiB t=3 : 1,42 s  | 2 GiB t=1 : 1,05 s   | 2 GiB t=2 : 1,96 s
/// Règle (D6) : le plus fort qui reste sous ~2 secondes. La mémoire passe avant les passes : c'est elle
/// qui coûte le plus cher à un attaquant équipé de cartes graphiques. 2 GiB est aussi le plafond accepté à
/// la lecture (`M_MAX`) : pour renforcer plus tard, il restera `t` (jusqu'à `T_MAX`).
/// Les 4 voies sont calculées l'une après l'autre (feature `parallel` d'`argon2` non activée) : p = 4
/// suit la RFC sans coûter de temps en plus.
/// Prix : ouvrir un coffre demande 2 GiB de mémoire libre pendant ~2 s.
pub const PARAMETRES: Parametres = Parametres {
    m: 2 * 1024 * 1024,
    t: 2,
    p: 4,
};

/// L'erreur rendue quand le système ne fournit pas de hasard (cas rarissime : très tôt au démarrage d'un
/// Linux, par exemple). Mieux vaut s'arrêter que chiffrer avec un sel ou un nonce prévisible.
const HASARD_INDISPONIBLE: Erreur = Erreur::Systeme {
    action: "tirer des octets au hasard",
    genre: ErrorKind::Other,
};

/// La clé de chiffrement, tirée du mot de passe maître par `deriver`.
///
/// `Box<[u8; 32]>` : la clé vit à UN endroit du tas. Déplacer une `Cle` (la rendre d'une fonction) ne
/// déplace que le pointeur, sans laisser de copie de la clé sur la pile.
/// Pas de `Clone` : chaque copie serait une copie de plus à effacer. Le champ est privé : seul ce module
/// lit la clé.
pub struct Cle(Box<[u8; TAILLE_CLE]>);

// Même schéma que `Secret` (secret.rs) : des zéros sur la clé quand elle est libérée.
impl Drop for Cle {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// Marqueur : `Cle` s'efface toute seule à la libération (grâce au `Drop` ci-dessus).
impl ZeroizeOnDrop for Cle {}

// `Debug` écrit à la main : la version dérivée afficherait les 32 octets de la clé.
impl fmt::Debug for Cle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cle([masquée])")
    }
}

/// Tire un sel neuf, pour un nouveau coffre.
/// Sortie : 16 octets du hasard du système (`getrandom`, qui lit le noyau sous Linux).
/// Erreur : `Systeme` si le système ne fournit pas de hasard.
/// Pourquoi : deux coffres avec le même mot de passe auront deux clés différentes ; un attaquant ne peut
/// pas préparer de table de mots de passe à l'avance.
pub fn nouveau_sel() -> Result<[u8; TAILLE_SEL], Erreur> {
    // `try_generate` (trait `Generate`) remplit le tableau depuis le hasard du système et rend une erreur,
    // au lieu de paniquer comme `generate`, si ce hasard est indisponible.
    <[u8; TAILLE_SEL]>::try_generate().map_err(|_| HASARD_INDISPONIBLE)
}

/// Tire `N` octets du hasard du système (comme `nouveau_sel`), dans un tableau effacé à la libération.
/// Utilisé par : la commande `generer` (la valeur d'un nouveau secret).
/// Erreur : `Systeme` si le système ne fournit pas de hasard.
/// `const N: usize` : la taille fait partie du type (`[u8; 32]`), choisie par l'appelant à la compilation.
pub fn octets_au_hasard<const N: usize>() -> Result<Zeroizing<[u8; N]>, Erreur> {
    // Le tableau passe directement dans un `Zeroizing` : des zéros seront écrits dessus à sa libération.
    <[u8; N]>::try_generate()
        .map(Zeroizing::new)
        .map_err(|_| HASARD_INDISPONIBLE)
}

/// Dérive la clé de chiffrement depuis le mot de passe maître, avec Argon2id.
/// Entrées : le mot de passe (octets), le sel et les réglages (ceux de l'en-tête du coffre).
/// Sortie : la clé de 32 octets.
/// Erreurs : `EnteteAbime` si un réglage sort des bornes d'`entete.rs` ; `Systeme` si Argon2 échoue
/// (mémoire insuffisante, le plus souvent).
/// Pourquoi Argon2id : il oblige chaque essai de mot de passe à remplir `m` KiB de mémoire, `t` fois ;
/// deviner le mot de passe par force brute devient lent et coûteux, même sur carte graphique.
pub fn deriver(
    mot_de_passe: &[u8],
    sel: &[u8; TAILLE_SEL],
    parametres: &Parametres,
) -> Result<Cle, Erreur> {
    // Les bornes ici aussi, pas seulement à la lecture de l'en-tête : la fonction qui lance Argon2 est la
    // dernière à pouvoir refuser un réglage démesuré (D8).
    parametres.verifier()?; // avant Argon2
    // `Params::new(m, t, p, taille de sortie)` : la crate revérifie ses propres limites.
    let params = Params::new(parametres.m, parametres.t, parametres.p, Some(TAILLE_CLE))
        .map_err(erreur_argon2)?;
    // Variante et version écrites en toutes lettres, sans compter sur les valeurs par défaut de la crate :
    // Argon2id (RFC 9106 section 3.1, la variante recommandée) et la version 0x13 (la seule de la RFC).
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // La sortie s'écrit directement dans la `Cle` : aucune copie intermédiaire. Si Argon2 échoue, `cle`
    // est libérée par le `?`, donc effacée.
    let mut cle = Cle(Box::new([0; TAILLE_CLE]));
    argon2
        .hash_password_into(mot_de_passe, sel, &mut cle.0[..])
        .map_err(erreur_argon2)?;
    Ok(cle)
}

/// Traduit une erreur d'Argon2 en `Erreur` du coffre (sans détail venu du mot de passe ou du fichier).
fn erreur_argon2(e: argon2::Error) -> Erreur {
    let genre = if e == argon2::Error::OutOfMemory {
        ErrorKind::OutOfMemory
    } else {
        ErrorKind::Other
    };
    Erreur::Systeme {
        action: "dériver la clé avec Argon2id",
        genre,
    }
}

/// Crée le chiffreur XChaCha20-Poly1305 depuis la clé.
/// Le chiffreur garde une copie de la clé ; la feature `zeroize` (Cargo.toml) l'efface à sa libération.
fn chiffreur(cle: &Cle) -> XChaCha20Poly1305 {
    // `(&*cle.0).into()` : convertit `&[u8; 32]` en `&Key`, le type de tableau de la crate.
    XChaCha20Poly1305::new((&*cle.0).into())
}

/// Le message à chiffrer ou déchiffrer, accompagné de ses données associées (les 59 octets d'en-tête).
/// Un seul endroit décide de l'AAD, pour `chiffrer` comme pour `dechiffrer` : les deux ne peuvent pas
/// diverger.
fn avec_en_tete<'a>(msg: &'a [u8], donnees_associees: &'a [u8]) -> Payload<'a, 'a> {
    Payload {
        msg,
        aad: donnees_associees,
    }
}

/// Chiffre la liste des secrets et rend le fichier complet : `en-tête | texte chiffré | tag`.
/// Entrées : la clé, les réglages et le sel qui l'ont produite (écrits dans l'en-tête), la liste.
/// Erreurs : `EnteteAbime` (réglages hors bornes), celles de `contenu::encoder`, `Systeme` (pas de hasard).
/// Pourquoi un nonce neuf à chaque appel : chiffrer deux contenus avec la même clé et le même nonce
/// révélerait leur différence. 24 octets tirés au hasard : la probabilité d'en tirer deux fois le même est
/// négligeable (c'est l'intérêt du « X » de XChaCha20 face aux 12 octets de ChaCha20).
pub fn chiffrer(
    cle: &Cle,
    parametres: &Parametres,
    sel: &[u8; TAILLE_SEL],
    entrees: &Entrees,
) -> Result<Vec<u8>, Erreur> {
    // On vérifie à l'écriture ce qu'on exigera à la lecture : un coffre écrit est toujours relisible.
    parametres.verifier()?; // ce qu'on exigera à la lecture
    // Les secrets en clair, dans un tampon qui s'efface tout seul (`Zeroizing`).
    let clair = contenu::encoder(entrees)?;
    let nonce = <[u8; TAILLE_NONCE]>::try_generate().map_err(|_| HASARD_INDISPONIBLE)?;
    let entete = Entete {
        parametres: *parametres,
        sel: *sel,
        nonce,
    };
    let donnees_associees = entete.en_octets();
    // `encrypt` rend `texte chiffré | tag`, dans un nouveau `Vec`. Il ne peut échouer que pour un message
    // de plus de 256 Gio (limite de ChaCha20) : impossible ici, mais on ne panique pas pour autant.
    let chiffre = chiffreur(cle)
        .encrypt((&nonce).into(), avec_en_tete(&clair, &donnees_associees))
        .map_err(|_| Erreur::ContenuAbime("contenu trop long pour être chiffré"))?;
    // `concat` colle les deux morceaux dans un seul `Vec` : l'en-tête en clair, puis le chiffré.
    Ok([&donnees_associees[..], &chiffre].concat())
}

/// Déchiffre un fichier complet avec la clé et rend la liste des secrets.
/// Erreurs : `EnteteAbime` (en-tête illisible), `Dechiffrement` (fichier trop court pour le tag, tag faux :
/// mauvaise clé ou fichier modifié, sans dire lequel), puis celles de `contenu::decoder`.
/// Le fichier vient du disque : aucune de ses valeurs n'est crue sans vérification.
pub fn dechiffrer(cle: &Cle, fichier: &[u8]) -> Result<Entrees, Erreur> {
    let entete = Entete::lire(fichier)?;
    // L'AAD est faite des 59 premiers octets DU FICHIER, tels quels (pas d'un en-tête réécrit).
    // `split_at_checked` rend `None` au lieu de paniquer si le fichier est trop court.
    let (donnees_associees, chiffre) = fichier
        .split_at_checked(TAILLE)
        .ok_or(Erreur::EnteteAbime("fichier trop court"))?;
    // Au moins la place du tag. La crate le vérifierait aussi ; écrit ici, cela se voit.
    if chiffre.len() < TAILLE_TAG {
        return Err(Erreur::Dechiffrement);
    }
    // `decrypt` vérifie le tag (sur l'AAD et le chiffré) AVANT de rendre quoi que ce soit. Son erreur ne
    // dit rien de plus que « refusé » : on la rend telle quelle, en `Dechiffrement`.
    // Le texte clair passe aussitôt dans un `Zeroizing` : effacé à la fin de la fonction.
    let clair = Zeroizing::new(
        chiffreur(cle)
            .decrypt(
                (&entete.nonce).into(),
                avec_en_tete(chiffre, donnees_associees),
            )
            .map_err(|_| Erreur::Dechiffrement)?,
    );
    contenu::decoder(&clair)
}

/// Ouvre un coffre avec le mot de passe maître : lit l'en-tête, dérive la clé, déchiffre.
/// Sortie : la liste des secrets, la clé et l'en-tête. La commande `ajouter` (V0.2) réécrira le coffre
/// avec la même clé et le même sel, sans relancer Argon2 (décision D7).
/// Erreurs : celles de `Entete::lire`, `deriver` et `dechiffrer`.
pub fn ouvrir(mot_de_passe: &[u8], fichier: &[u8]) -> Result<(Entrees, Cle, Entete), Erreur> {
    // L'en-tête D'ABORD : ses bornes refusent un réglage démesuré avant tout calcul d'Argon2 (D8).
    let entete = Entete::lire(fichier)?;
    let cle = deriver(mot_de_passe, &entete.sel, &entete.parametres)?;
    let entrees = dechiffrer(&cle, fichier)?;
    Ok((entrees, cle, entete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entete::{M_MAX, M_MIN, P_MAX, P_MIN, T_MIN};
    use crate::secret::Secret;
    use std::time::{Duration, Instant};

    /// Les réglages des tests : le minimum des bornes (64 MiB, 1 passe, 1 voie), pour une suite rapide.
    /// Ils ne protègent pas un vrai coffre : seulement des valeurs fictives.
    const ESSAI: Parametres = Parametres {
        m: M_MIN,
        t: T_MIN,
        p: P_MIN,
    };

    /// Le coffre figé du dépôt (test 8), et son mot de passe FICTIF : il garde le format stable.
    const REFERENCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/reference.chiffre");
    const MOT_DE_PASSE_REFERENCE: &[u8] = b"mot-de-passe-de-reference-fictif";

    /// Construit une liste à partir de couples (nom, valeur) fictifs.
    fn liste(couples: &[(&str, &[u8])]) -> Entrees {
        couples
            .iter()
            .map(|(n, v)| (n.to_string(), Secret::copier(v)))
            .collect()
    }

    /// Trois secrets fictifs, pour les allers-retours.
    fn exemple() -> Entrees {
        liste(&[
            ("grafana_admin_password", b"valeur-fictive-1"),
            ("serveur_http_password", b"valeur-fictive-2"),
            ("binaire", b"\0\xff\x01"),
        ])
    }

    /// Les deux secrets fictifs du coffre de référence.
    fn contenu_reference() -> Entrees {
        liste(&[
            ("exemple_a", b"valeur-de-reference-a"),
            ("exemple_b", b"valeur-de-reference-b"),
        ])
    }

    /// Vérifie que deux listes ont les mêmes noms et les mêmes valeurs (`Secret` n'a pas `PartialEq`).
    fn identiques(a: &Entrees, b: &Entrees) {
        assert_eq!(a.len(), b.len());
        for ((na, va), (nb, vb)) in a.iter().zip(b.iter()) {
            assert_eq!(na, nb);
            assert_eq!(va.exposer(), vb.exposer(), "valeur de {na}");
        }
    }

    // Test 1 : chiffrer puis relire, par `dechiffrer` (clé connue) et par `ouvrir` (mot de passe).
    #[test]
    fn aller_retour() {
        let sel = nouveau_sel().unwrap();
        let cle = deriver(b"mot-de-passe-fictif", &sel, &ESSAI).unwrap();
        let fichier = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        identiques(&dechiffrer(&cle, &fichier).unwrap(), &exemple());

        let (entrees, cle_rendue, entete) = ouvrir(b"mot-de-passe-fictif", &fichier).unwrap();
        identiques(&entrees, &exemple());
        assert_eq!(entete.parametres, ESSAI);
        assert_eq!(entete.sel, sel);
        // D7 : la clé et l'en-tête rendus suffisent pour réécrire le coffre sans relancer Argon2.
        let reecrit = chiffrer(&cle_rendue, &entete.parametres, &entete.sel, &entrees).unwrap();
        identiques(&dechiffrer(&cle, &reecrit).unwrap(), &exemple());
        // Un coffre vide aussi (0 octet de contenu, il ne reste que le tag).
        let vide = chiffrer(&cle, &ESSAI, &sel, &Entrees::new()).unwrap();
        assert!(dechiffrer(&cle, &vide).unwrap().is_empty());
    }

    // Test 2 : un autre mot de passe donne une autre clé, et le tag ne correspond plus.
    #[test]
    fn mauvais_mot_de_passe() {
        let sel = nouveau_sel().unwrap();
        let cle = deriver(b"mot-de-passe-fictif", &sel, &ESSAI).unwrap();
        let fichier = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        assert_eq!(
            ouvrir(b"autre-mot-de-passe-fictif", &fichier).err(),
            Some(Erreur::Dechiffrement)
        );
    }

    // Test 3 : chaque octet du fichier compte, en-tête compris (c'est la preuve que l'AAD est authentifiée).
    #[test]
    fn chaque_octet_modifie_est_refuse() {
        let sel = [3; TAILLE_SEL];
        let cle = deriver(b"mot-de-passe-fictif", &sel, &ESSAI).unwrap();
        let fichier = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        assert!(
            dechiffrer(&cle, &fichier).is_ok(),
            "le fichier intact doit passer"
        );
        for i in 0..fichier.len() {
            let mut abime = fichier.clone();
            abime[i] ^= 0x01;
            let r = dechiffrer(&cle, &abime);
            // Un octet de l'en-tête peut aussi être refusé plus tôt, par `Entete::lire` (signature, bornes).
            let attendu = matches!(r, Err(Erreur::Dechiffrement))
                || (i < TAILLE && matches!(r, Err(Erreur::EnteteAbime(_))));
            assert!(attendu, "octet {i} modifié : {r:?}");
        }
    }

    // Test 4 : un fichier coupé à n'importe quelle longueur est refusé, sans panique.
    #[test]
    fn fichier_tronque_a_chaque_longueur() {
        let sel = [4; TAILLE_SEL];
        let cle = deriver(b"mot-de-passe-fictif", &sel, &ESSAI).unwrap();
        let fichier = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        for n in 0..fichier.len() {
            assert!(
                dechiffrer(&cle, &fichier[..n]).is_err(),
                "coupé à {n} octets"
            );
        }
    }

    // Test 5 : un nonce neuf à chaque écriture, le reste de l'en-tête identique.
    #[test]
    fn deux_chiffrements_different() {
        let sel = [5; TAILLE_SEL];
        let cle = deriver(b"mot-de-passe-fictif", &sel, &ESSAI).unwrap();
        let a = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        let b = chiffrer(&cle, &ESSAI, &sel, &exemple()).unwrap();
        assert_ne!(a, b);
        assert_eq!(a[..19], b[..19], "signature, version et paramètres");
        assert_eq!(a[19..35], sel);
        assert_eq!(b[19..35], sel);
        assert_ne!(a[35..TAILLE], b[35..TAILLE], "nonce");
        assert_ne!(a[35..TAILLE], [0; TAILLE_NONCE]);
    }

    // Test 6 : des paramètres hors bornes sont refusés AVANT Argon2 (sinon : secondes et gigaoctets).
    #[test]
    fn refuse_des_parametres_hors_bornes_sans_lancer_argon2() {
        let entete = Entete {
            parametres: Parametres {
                m: M_MAX + 1,
                ..ESSAI
            },
            sel: [6; TAILLE_SEL],
            nonce: [6; TAILLE_NONCE],
        };
        let mut fichier = entete.en_octets().to_vec();
        fichier.extend_from_slice(&[0; 64]); // un faux texte chiffré, pour que seul l'en-tête soit en cause
        // `P_MAX + 1` : Argon2, lui, l'accepterait (il monte à 2^24 - 1) ; c'est notre borne qui le refuse.
        let trop = Parametres {
            p: P_MAX + 1,
            ..ESSAI
        };
        let cle = Cle(Box::new([0; TAILLE_CLE]));

        let debut = Instant::now();
        assert!(matches!(
            ouvrir(b"mot-de-passe-fictif", &fichier),
            Err(Erreur::EnteteAbime(_))
        ));
        assert!(matches!(
            deriver(b"mot-de-passe-fictif", &[6; TAILLE_SEL], &trop),
            Err(Erreur::EnteteAbime(_))
        ));
        // À l'écriture aussi : un coffre écrit doit rester relisible.
        assert!(matches!(
            chiffrer(&cle, &trop, &[6; TAILLE_SEL], &exemple()),
            Err(Erreur::EnteteAbime(_))
        ));
        assert!(debut.elapsed() < Duration::from_millis(50));
    }

    // Test 7 : les réglages des nouveaux coffres valent au moins le « SECOND RECOMMENDED » de la RFC 9106.
    #[test]
    fn parametres_au_moins_rfc_9106() {
        let p = PARAMETRES;
        let memoire_et_passes =
            (p.m >= 64 * 1024 && p.t >= 3) || (p.m >= 2 * 1024 * 1024 && p.t >= 1);
        assert!(memoire_et_passes && p.p >= 4, "{p:?}");
        assert_eq!(p.verifier(), Ok(()));
    }

    // Test 8 : le coffre figé du dépôt se relit toujours (format stable, Argon2id v0x13).
    #[test]
    fn relit_le_coffre_de_reference() {
        let fichier = std::fs::read(REFERENCE).unwrap();
        let (entrees, _cle, entete) = ouvrir(MOT_DE_PASSE_REFERENCE, &fichier).unwrap();
        assert_eq!(entete.parametres, ESSAI);
        identiques(&entrees, &contenu_reference());
    }

    // Test 9 : `{:?}` ne montre jamais la clé.
    #[test]
    fn debug_ne_montre_jamais_la_cle() {
        let cle = Cle(Box::new([42; TAILLE_CLE]));
        let texte = format!("{cle:?} {cle:#?}");
        assert!(!texte.contains("42"), "{texte}");
        assert!(texte.contains("masquée"), "{texte}");
    }

    // Vérifié à la compilation : si `Cle` n'implémentait plus `ZeroizeOnDrop`, ce test ne compilerait pas.
    #[test]
    fn cle_s_efface_a_la_liberation() {
        fn exige<T: ZeroizeOnDrop>() {}
        exige::<Cle>();
    }

    #[test]
    fn octets_au_hasard_different_a_chaque_tirage() {
        let a = octets_au_hasard::<32>().unwrap();
        let b = octets_au_hasard::<32>().unwrap();
        assert_ne!(*a, *b);
        assert_ne!(*a, [0; 32]);
    }

    #[test]
    fn deux_sels_different() {
        assert_ne!(nouveau_sel().unwrap(), nouveau_sel().unwrap());
    }

    /// Écrit `tests/reference.chiffre`. Lancé UNE fois, à la main, puis le fichier est commité :
    ///   scripts/conteneur.sh cargo test --release -- --ignored ecrire_le_coffre_de_reference
    /// Le relancer changerait le fichier (sel et nonce neufs) : inutile, sauf nouvelle version du format.
    #[test]
    #[ignore = "écrit le coffre de référence ; à lancer à la main"]
    fn ecrire_le_coffre_de_reference() {
        let sel = nouveau_sel().unwrap();
        let cle = deriver(MOT_DE_PASSE_REFERENCE, &sel, &ESSAI).unwrap();
        let fichier = chiffrer(&cle, &ESSAI, &sel, &contenu_reference()).unwrap();
        std::fs::write(REFERENCE, fichier).unwrap();
    }

    /// Mesure `deriver` pour quelques réglages (décision D6). À lancer en `--release` (le mode debug est
    /// beaucoup plus lent, et ce n'est pas lui que Piotr utilisera) :
    ///   scripts/conteneur.sh cargo test --release -- --ignored mesurer_argon2 --nocapture
    #[test]
    #[ignore = "mesure du temps d'Argon2id ; à lancer à la main, en --release"]
    fn mesurer_argon2() {
        let candidats = [
            (64 * 1024, 3, 4),
            (256 * 1024, 3, 4),
            (512 * 1024, 2, 4),
            (512 * 1024, 3, 4),
            (1024 * 1024, 1, 4),
            (1024 * 1024, 2, 4),
            (1024 * 1024, 3, 4),
            (2 * 1024 * 1024, 1, 4),
            (2 * 1024 * 1024, 2, 4),
        ];
        for (m, t, p) in candidats {
            let mut durees = Vec::new();
            // 3 essais, on garde la médiane : un essai isolé peut tomber sur une machine occupée.
            for _ in 0..3 {
                let debut = Instant::now();
                deriver(b"mesure", &[0; TAILLE_SEL], &Parametres { m, t, p }).unwrap();
                durees.push(debut.elapsed());
            }
            durees.sort();
            println!(
                "m = {:>4} MiB, t = {t}, p = {p} : {:.2} s",
                m / 1024,
                durees[1].as_secs_f64()
            );
        }
    }
}

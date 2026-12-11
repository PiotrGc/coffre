//! L'en-tête du fichier chiffré : 59 octets en clair au début du fichier (décisions D3 et D8).
//! Utilisé par : plus tard `crypto.rs`, qui passe ces 59 octets comme « données associées » au
//! chiffrement : ils ne sont pas secrets, mais toute modification fera échouer le déchiffrement.
//! Ne chiffre rien : il écrit et relit l'en-tête, et refuse un en-tête hors des bornes.
//!
//! Disposition (entiers en petit-boutiste) :
//!   0..6    signature `COFFRE`
//!   6       version du format (1)
//!   7..11   m : mémoire d'Argon2id, en KiB (u32)
//!   11..15  t : nombre de passes d'Argon2id (u32)
//!   15..19  p : parallélisme d'Argon2id (u32)
//!   19..35  sel d'Argon2id (16 octets)
//!   35..59  nonce de XChaCha20-Poly1305 (24 octets)

use crate::erreur::Erreur;

/// Les 6 premiers octets de tout coffre : reconnaître le fichier avant de lire le reste.
pub const SIGNATURE: [u8; 6] = *b"COFFRE";
/// Version du format. Changer la disposition ci-dessus = passer à la version 2.
pub const VERSION: u8 = 1;
/// 16 octets : la taille de sel recommandée par la RFC 9106 (section 3.1).
pub const TAILLE_SEL: usize = 16;
/// 24 octets : la taille du nonce de XChaCha20-Poly1305 (le « X » : 192 bits au lieu de 96).
pub const TAILLE_NONCE: usize = 24;
/// Taille totale de l'en-tête : 6 + 1 + 3 × 4 + 16 + 24.
pub const TAILLE: usize = 59;

// Bornes des paramètres acceptés à la lecture (D8). Elles servent à refuser un fichier abîmé AVANT de
// lancer Argon2 : un `m` de 4 Gio ou un `t` d'un milliard bloqueraient le PC.
/// 64 MiB : la mémoire du réglage « SECOND RECOMMENDED » de la RFC 9106 (section 4).
pub const M_MIN: u32 = 64 * 1024;
/// 2 GiB : la mémoire du réglage « FIRST RECOMMENDED » de la RFC 9106 (section 4), notre plafond.
pub const M_MAX: u32 = 2 * 1024 * 1024;
pub const T_MIN: u32 = 1;
pub const T_MAX: u32 = 10;
pub const P_MIN: u32 = 1;
pub const P_MAX: u32 = 8;

/// Les réglages d'Argon2id. Ils sont rangés dans l'en-tête pour pouvoir les renforcer plus tard sans
/// rendre les anciens coffres illisibles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parametres {
    /// Mémoire, en KiB.
    pub m: u32,
    /// Nombre de passes sur la mémoire.
    pub t: u32,
    /// Parallélisme (nombre de « voies »).
    pub p: u32,
}

impl Parametres {
    /// Vérifie que chaque paramètre est dans ses bornes. Rend `EnteteAbime` sinon.
    pub fn verifier(&self) -> Result<(), Erreur> {
        if !(M_MIN..=M_MAX).contains(&self.m) {
            return Err(Erreur::EnteteAbime("mémoire d'Argon2 hors bornes"));
        }
        if !(T_MIN..=T_MAX).contains(&self.t) {
            return Err(Erreur::EnteteAbime("passes d'Argon2 hors bornes"));
        }
        if !(P_MIN..=P_MAX).contains(&self.p) {
            return Err(Erreur::EnteteAbime("parallélisme d'Argon2 hors bornes"));
        }
        Ok(())
    }
}

/// L'en-tête d'un coffre. Rien de secret ici : le sel et le nonce peuvent être publics, leur rôle est
/// d'être différents d'un coffre (sel) ou d'une écriture (nonce) à l'autre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entete {
    pub parametres: Parametres,
    pub sel: [u8; TAILLE_SEL],
    pub nonce: [u8; TAILLE_NONCE],
}

impl Entete {
    /// Écrit l'en-tête en 59 octets, selon la disposition du haut du fichier.
    pub fn en_octets(&self) -> [u8; TAILLE] {
        let mut o = [0u8; TAILLE];
        o[0..6].copy_from_slice(&SIGNATURE);
        o[6] = VERSION;
        o[7..11].copy_from_slice(&self.parametres.m.to_le_bytes());
        o[11..15].copy_from_slice(&self.parametres.t.to_le_bytes());
        o[15..19].copy_from_slice(&self.parametres.p.to_le_bytes());
        o[19..35].copy_from_slice(&self.sel);
        o[35..59].copy_from_slice(&self.nonce);
        o
    }

    /// Lit l'en-tête au début de `octets` (le reste, le texte chiffré, n'est pas lu ici).
    /// Erreurs (`EnteteAbime`) : moins de 59 octets, signature ou version inconnue, paramètre hors bornes.
    pub fn lire(octets: &[u8]) -> Result<Entete, Erreur> {
        // `first_chunk::<59>()` rend les 59 premiers octets comme un tableau de taille fixe, ou `None`
        // s'il y en a moins. Avec un tableau `[u8; 59]`, les découpes plus bas ne peuvent plus déborder.
        let o: &[u8; TAILLE] = octets
            .first_chunk()
            .ok_or(Erreur::EnteteAbime("fichier trop court"))?;
        if o[0..6] != SIGNATURE {
            return Err(Erreur::EnteteAbime("ce n'est pas un coffre"));
        }
        if o[6] != VERSION {
            return Err(Erreur::EnteteAbime("version du format inconnue"));
        }
        let u32_a =
            |debut: usize| u32::from_le_bytes([o[debut], o[debut + 1], o[debut + 2], o[debut + 3]]);
        let parametres = Parametres {
            m: u32_a(7),
            t: u32_a(11),
            p: u32_a(15),
        };
        // Les bornes avant tout le reste : c'est ce qui protège d'un Argon2 démesuré (D8).
        parametres.verifier()?;

        let mut sel = [0u8; TAILLE_SEL];
        sel.copy_from_slice(&o[19..35]);
        let mut nonce = [0u8; TAILLE_NONCE];
        nonce.copy_from_slice(&o[35..59]);
        Ok(Entete {
            parametres,
            sel,
            nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exemple() -> Entete {
        Entete {
            parametres: Parametres {
                m: M_MIN,
                t: 3,
                p: 4,
            },
            sel: [7; TAILLE_SEL],
            nonce: [9; TAILLE_NONCE],
        }
    }

    #[test]
    fn aller_retour() {
        let e = exemple();
        assert_eq!(Entete::lire(&e.en_octets()), Ok(e));
    }

    #[test]
    fn disposition_exacte() {
        let mut e = exemple();
        e.parametres = Parametres {
            m: 0x0001_0203,
            t: 4,
            p: 5,
        };
        let o = e.en_octets();
        assert_eq!(&o[0..7], b"COFFRE\x01");
        assert_eq!(&o[7..11], &[0x03, 0x02, 0x01, 0x00]);
        assert_eq!(&o[11..15], &[4, 0, 0, 0]);
        assert_eq!(&o[15..19], &[5, 0, 0, 0]);
        assert_eq!(&o[19..35], &[7; 16]);
        assert_eq!(&o[35..59], &[9; 24]);
    }

    #[test]
    fn lit_le_debut_d_un_fichier_plus_long() {
        let mut fichier = exemple().en_octets().to_vec();
        fichier.extend_from_slice(b"texte chiffre");
        assert_eq!(Entete::lire(&fichier), Ok(exemple()));
    }

    #[test]
    fn refuse_un_en_tete_trop_court() {
        let o = exemple().en_octets();
        for n in 0..TAILLE {
            assert!(
                matches!(Entete::lire(&o[..n]), Err(Erreur::EnteteAbime(_))),
                "{n} octets"
            );
        }
    }

    #[test]
    fn refuse_une_signature_ou_une_version_inconnue() {
        let mut signature = exemple().en_octets();
        signature[0] = b'X';
        let mut v0 = exemple().en_octets();
        v0[6] = 0;
        let mut v2 = exemple().en_octets();
        v2[6] = 2;
        for o in [signature, v0, v2] {
            assert!(matches!(Entete::lire(&o), Err(Erreur::EnteteAbime(_))));
        }
    }

    #[test]
    fn bornes_des_parametres() {
        let bon = Parametres {
            m: M_MIN,
            t: T_MIN,
            p: P_MIN,
        };
        let haut = Parametres {
            m: M_MAX,
            t: T_MAX,
            p: P_MAX,
        };
        assert_eq!(bon.verifier(), Ok(()));
        assert_eq!(haut.verifier(), Ok(()));
        let dehors = [
            Parametres {
                m: M_MIN - 1,
                ..bon
            },
            Parametres {
                m: M_MAX + 1,
                ..bon
            },
            Parametres {
                t: T_MIN - 1,
                ..bon
            },
            Parametres {
                t: T_MAX + 1,
                ..bon
            },
            Parametres {
                p: P_MIN - 1,
                ..bon
            },
            Parametres {
                p: P_MAX + 1,
                ..bon
            },
        ];
        for p in dehors {
            assert!(matches!(p.verifier(), Err(Erreur::EnteteAbime(_))), "{p:?}");
            // Et à la lecture d'un en-tête qui les contient :
            let e = Entete {
                parametres: p,
                ..exemple()
            };
            assert!(matches!(
                Entete::lire(&e.en_octets()),
                Err(Erreur::EnteteAbime(_))
            ));
        }
    }
}
